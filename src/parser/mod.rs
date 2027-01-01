/*!
parser module maintains the main logic for processing BGP and MRT messages.
*/
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
use crate::models::{BgpElem, MrtMessage, MrtRecord, Peer, TableDumpV2Message};
use log::{debug, error, warn};
use std::collections::HashMap;
use std::io::{BufReader, Cursor, Read};
use std::sync::Arc;
pub use text_dump::{detect_text_dump, infer_timestamp_from_path, TextDumpElemIterator};

#[macro_use]
pub mod utils;
pub(crate) mod attr_scan;
pub mod bgp;
pub mod bmp;
pub mod filter;
pub mod iters;
pub mod mrt;
pub mod rpki;
pub mod text_dump;

#[cfg(feature = "rislive")]
pub mod rislive;

pub(crate) use self::utils::*;

pub use mrt::mrt_elem::{BgpUpdateElemIter, ElemError, Elementor, RecordElemIter};
#[cfg(feature = "oneio")]
use oneio::{get_cache_reader, get_reader, get_resumable_http_reader};

pub use crate::error::{ParserError, ParserErrorWithBytes};
pub use bmp::{
    parse_bmp_msg, parse_bmp_msg_with_add_path, parse_openbmp_header, parse_openbmp_msg,
};
pub use filter::*;
pub use iters::*;
pub use mrt::*;

#[cfg(feature = "rislive")]
pub use rislive::messages::{
    RisLiveClientMessage, RisLiveMeta, RisLiveRawFull, RisSubscribe, RisSubscribeSocketOptions,
    RisSubscribeType,
};
#[cfg(feature = "rislive")]
pub use rislive::{
    parse_ris_live_message, parse_ris_live_message_iter, parse_ris_live_message_json,
    parse_ris_live_message_raw, parse_ris_live_message_raw_full, RisLiveElemIter,
};

/// Opt-in diagnostic stream state owned by the parser.
pub(crate) struct DiagnosticState {
    pub(crate) sink: Option<Arc<dyn iters::DiagnosticSink>>,
    pub(crate) source_label: Option<String>,
    pub(crate) record_index: u64,
    pub(crate) stream_offset: u64,
    pub(crate) warned_unsupported: bool,
    peer_table: HashMap<u16, Peer>,
}

impl DiagnosticState {
    pub(crate) fn new(source_label: Option<String>) -> Self {
        Self {
            sink: None,
            source_label,
            record_index: 0,
            stream_offset: 0,
            warned_unsupported: false,
            peer_table: HashMap::new(),
        }
    }

    pub(crate) fn advance(&mut self, consumed: u64) {
        self.record_index = self.record_index.saturating_add(1);
        self.stream_offset = self.stream_offset.saturating_add(consumed);
    }

    /// Track TABLE_DUMP_V2 peer tables so RIB entry diagnostics can resolve
    /// peer_index to peer ASN/IP. One parser consumes one MRT source.
    pub(crate) fn observe_record(&mut self, record: &MrtRecord) {
        if let MrtMessage::TableDumpV2Message(TableDumpV2Message::PeerIndexTable(table)) =
            &record.message
        {
            self.peer_table = table.id_peer_map.clone();
        }
    }

    pub(crate) fn set_peer_table(&mut self, peers: &[Peer]) {
        self.peer_table = peers
            .iter()
            .enumerate()
            .filter_map(|(index, peer)| u16::try_from(index).ok().map(|index| (index, *peer)))
            .collect();
    }

    pub(crate) fn set_sink(&mut self, sink: Option<Arc<dyn iters::DiagnosticSink>>) {
        self.sink = sink;
    }

    pub(crate) fn build_record_diagnostics(
        &self,
        record: &MrtRecord,
        header: &crate::models::CommonHeader,
        body: &[u8],
    ) -> Vec<iters::ParserDiagnostic> {
        let occurrences =
            iters::collect_record_diagnostics_occurrences(record, header, body, &self.peer_table);
        if occurrences.is_empty() {
            return Vec::new();
        }
        let file = self.source_label.clone();
        occurrences
            .into_iter()
            .map(|occurrence| iters::ParserDiagnostic {
                severity: iters::DiagnosticSeverity::Warning,
                code: occurrence.warning.code(),
                message: occurrence.warning.to_string(),
                file: file.clone(),
                record_index: self.record_index,
                record_offset: self.stream_offset,
                byte_offset: self.stream_offset,
                byte_length: None,
                timestamp: Some(header.timestamp),
                record_type: Some(header.entry_type as u16),
                record_subtype: Some(header.entry_subtype),
                peer_asn: occurrence.peer_asn,
                peer_ip: occurrence.peer_ip,
                peer_index: occurrence.peer_index,
                entry_index: occurrence.entry_index,
                prefix: occurrence.prefix,
                message_type: occurrence.message_type,
                details: Some(iters::DiagnosticDetails::Validation {
                    action: occurrence.warning.action(),
                    warning: occurrence.warning,
                }),
            })
            .collect()
    }

    pub(crate) fn emit_record(&self, record: &MrtRecord, diagnostics: &[iters::ParserDiagnostic]) {
        if let Some(sink) = self.sink.as_ref() {
            sink.emit_record_with_peer_table(record, diagnostics, &self.peer_table);
        }
    }

    pub(crate) fn emit_error(
        &self,
        error: &ParserError,
        header: Option<&crate::models::CommonHeader>,
        record_offset: u64,
    ) {
        if matches!(error, ParserError::EofExpected) {
            return;
        }
        let Some(sink) = self.sink.as_ref() else {
            return;
        };
        if !sink.accepts(iters::DiagnosticSeverity::Error) {
            return;
        }
        let diagnostic = iters::ParserDiagnostic {
            severity: iters::DiagnosticSeverity::Error,
            code: error.code(),
            message: error.to_string(),
            file: self.source_label.clone(),
            record_index: self.record_index,
            record_offset,
            byte_offset: record_offset,
            byte_length: None,
            timestamp: header.map(|h| h.timestamp),
            record_type: header.map(|h| h.entry_type as u16),
            record_subtype: header.map(|h| h.entry_subtype),
            peer_asn: None,
            peer_ip: None,
            peer_index: None,
            entry_index: None,
            prefix: None,
            message_type: None,
            details: None,
        };
        sink.emit(&diagnostic);
    }

    pub(crate) fn emit_warnings(
        &self,
        record: &MrtRecord,
        header: &crate::models::CommonHeader,
        body: &[u8],
        record_offset: u64,
    ) {
        if self.sink.is_none() {
            return;
        }
        let diagnostics = self.build_record_diagnostics(record, header, body);
        // `record_offset` equals stream_offset at the record boundary; use the
        // explicit argument so callers that captured it before state changes
        // still pin the diagnostic to this record.
        if record_offset != self.stream_offset {
            let diagnostics = diagnostics
                .into_iter()
                .map(|mut diagnostic| {
                    diagnostic.record_offset = record_offset;
                    diagnostic.byte_offset = record_offset;
                    diagnostic
                })
                .collect::<Vec<_>>();
            self.emit_record(record, &diagnostics);
        } else {
            self.emit_record(record, &diagnostics);
        }
    }
}

pub struct BgpkitParser<R> {
    reader: R,
    core_dump: bool,
    filters: Vec<Filter>,
    options: ParserOptions,
    /// Streaming element iterator for text dumps. `None` for MRT input,
    /// which is parsed lazily through [`Self::next_record`].
    text_dump_iter: Option<Box<dyn Iterator<Item = BgpElem> + Send>>,
    /// Reusable buffer/table state for [`Self::next_record_elems`].
    elem_view_state: iters::elem_ref::ElemViewState,
    /// Opt-in MRT diagnostic sink and stream position state.
    pub(crate) diagnostics: DiagnosticState,
}

pub(crate) struct ParserOptions {
    show_warnings: bool,
    warned_zebra_compat: bool,
    logged_parse_error: bool,
    warned_view_scope: bool,
    warned_view_filters: bool,
}
impl Default for ParserOptions {
    fn default() -> Self {
        ParserOptions {
            show_warnings: true,
            warned_zebra_compat: false,
            logged_parse_error: false,
            warned_view_scope: false,
            warned_view_filters: false,
        }
    }
}

impl ParserOptions {
    /// Say once, per parser, that the borrowed element view met a record kind it does not serve.
    pub(crate) fn warn_view_scope_once(&mut self, kind: &str) {
        if self.show_warnings && !self.warned_view_scope {
            warn!(
                "next_record_elems cannot serve {kind}; skipping them (further occurrences for this parser will not be logged). Use into_elem_iter for every record kind."
            );
            self.warned_view_scope = true;
        }
    }

    /// Say once, per parser, that the borrowed view refuses a parser that carries filters.
    pub(crate) fn warn_view_filters_once(&mut self) {
        if self.show_warnings && !self.warned_view_filters {
            warn!(
                "next_record_elems does not apply filters, so it returns no records for this parser; use into_elem_iter when filters are set (further calls will not be logged)."
            );
            self.warned_view_filters = true;
        }
    }

    pub(crate) fn warn_zebra_compat_once(&mut self) {
        if self.show_warnings && !self.warned_zebra_compat {
            warn!(
                "recovered shortened Zebra BGP4MP records with missing envelope fields; substituting IPv4 zero addresses and interface index 0 (further occurrences for this parser will not be logged)"
            );
            self.warned_zebra_compat = true;
        }
    }

    /// Log a record-level parse error at `error` level the first time it happens for this
    /// parser, and at `debug` level afterwards. A corrupted stream re-synchronises header by
    /// header, which can otherwise produce one `error` line per 12 bytes of damaged input.
    ///
    /// `stops_iteration` is set when the iterator ends at this error (core dumps enabled), so
    /// there are no further errors to announce.
    fn log_parse_error_once(&mut self, error: &dyn std::fmt::Display, stops_iteration: bool) {
        if self.logged_parse_error {
            debug!("parser error: {}", error);
        } else if stops_iteration {
            error!("parser error: {}", error);
            self.logged_parse_error = true;
        } else {
            error!(
                "parser error: {} (further parse errors for this parser will be logged at debug level)",
                error
            );
            self.logged_parse_error = true;
        }
    }
}

#[cfg(feature = "oneio")]
impl BgpkitParser<Box<dyn Read + Send>> {
    /// Creating a new parser from a object that implements [Read] trait.
    pub fn new(path: &str) -> Result<Self, ParserErrorWithBytes> {
        let reader = get_reader(path)?;
        Ok(BgpkitParser {
            reader,
            core_dump: false,
            filters: vec![],
            options: ParserOptions::default(),
            text_dump_iter: None,
            elem_view_state: Default::default(),
            diagnostics: DiagnosticState::new(Some(path.to_string())),
        })
    }

    /// Creates a parser backed by an experimental resumable HTTP(S) reader.
    ///
    /// If a remote server drops a connection while the parser is reading, the
    /// reader reconnects with an HTTP Range request and continues at the last
    /// byte read. Resumed responses are validated by `oneio`; servers that do
    /// not support Range requests, or resources that change while being read,
    /// return an error instead of combining inconsistent bytes.
    ///
    /// This constructor is opt-in. [`BgpkitParser::new`] retains its existing
    /// reader behavior. Use a fallible iterator when the caller needs to
    /// handle an unrecoverable read failure explicitly.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use bgpkit_parser::BgpkitParser;
    ///
    /// let url = "https://data.ris.ripe.net/rrc00/latest-update.gz";
    /// let parser = BgpkitParser::new_resumable_http(url)?;
    /// # Ok::<(), bgpkit_parser::ParserErrorWithBytes>(())
    /// ```
    pub fn new_resumable_http(path: &str) -> Result<Self, ParserErrorWithBytes> {
        let reader = get_resumable_http_reader(path)?;
        Ok(BgpkitParser {
            reader,
            core_dump: false,
            filters: vec![],
            options: ParserOptions::default(),
            text_dump_iter: None,
            elem_view_state: Default::default(),
            diagnostics: DiagnosticState::new(Some(path.to_string())),
        })
    }

    /// Creating a new parser that also caches the remote content to a local cache directory.
    ///
    /// The cache file name is generated by the following format: `cache-<crc32 of file name>-<file name>`.
    /// For example, the remote file `http://archive.routeviews.org/route-views.chile/bgpdata/2023.03/RIBS/rib.20230326.0600.bz2`
    /// will be cached as `cache-682cb1eb-rib.20230326.0600.bz2` in the cache directory.
    pub fn new_cached(path: &str, cache_dir: &str) -> Result<Self, ParserErrorWithBytes> {
        let file_name = path.rsplit('/').next().unwrap_or(path).to_string();
        let new_file_name = format!(
            "cache-{}",
            add_suffix_to_filename(file_name.as_str(), crc32(path).as_str())
        );
        let reader = get_cache_reader(path, cache_dir, Some(new_file_name), false)?;
        Ok(BgpkitParser {
            reader,
            core_dump: false,
            filters: vec![],
            options: ParserOptions::default(),
            text_dump_iter: None,
            elem_view_state: Default::default(),
            diagnostics: DiagnosticState::new(Some(path.to_string())),
        })
    }

    /// Create a parser for a Cisco `sh ip bgp` text dump (PCH daily snapshots
    /// or route-views `oix-full-snapshot-*` files).
    ///
    /// The file is auto-decompressed by oneio. The timestamp for all elements
    /// is inferred from the file name when possible. To override the timestamp,
    /// use [`from_text_reader_with_timestamp`](Self::from_text_reader_with_timestamp)
    /// directly. The resulting parser streams [`BgpElem`]s lazily — one route
    /// line at a time, constant memory. Calling [`into_record_iter`](Self::into_record_iter)
    /// or [`next_record`](Self::next_record) on a text-dump parser returns no
    /// records (text dumps have no MRT-record representation); use
    /// [`into_elem_iter`](Self::into_elem_iter) or the `for elem in parser` loop instead.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use bgpkit_parser::BgpkitParser;
    ///
    /// let url = "https://downloads.pch.net/files/Routing_Data/IPv4_daily_snapshots/2026/07/route-collector.bom2.pch.net/route-collector.bom2.pch.net-ipv4_bgp_routes.2026.07.01.gz";
    /// for elem in BgpkitParser::new_text(url).unwrap() {
    ///     println!("{elem}");
    /// }
    /// ```
    pub fn new_text(path: &str) -> Result<Self, ParserErrorWithBytes> {
        let timestamp = infer_timestamp_from_path(path).unwrap_or(0.0);
        let reader = get_reader(path)?;
        let mut parser = Self::from_text_reader_with_timestamp(reader, timestamp)?;
        parser.diagnostics.source_label = Some(path.to_string());
        Ok(parser)
    }

    /// Create a parser that auto-detects whether the input is an MRT file or a
    /// Cisco `sh ip bgp` text dump, parsing accordingly.
    ///
    /// Peeks the first 256 bytes: if they look like a Cisco text dump the file
    /// is parsed as one (timestamp inferred from the path); otherwise it is
    /// treated as MRT and parsed lazily as usual. This is the most convenient
    /// constructor when the input type is unknown.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use bgpkit_parser::BgpkitParser;
    ///
    /// // works for either MRT or text dumps
    /// for elem in BgpkitParser::new_auto("https://downloads.pch.net/files/Routing_Data/IPv4_daily_snapshots/2026/07/route-collector.bom2.pch.net/route-collector.bom2.pch.net-ipv4_bgp_routes.2026.07.01.gz").unwrap() {
    ///     println!("{elem}");
    /// }
    /// ```
    pub fn new_auto(path: &str) -> Result<Self, ParserErrorWithBytes> {
        let reader = get_reader(path)?;
        let mut parser =
            Self::from_auto_reader_with_timestamp(reader, infer_timestamp_from_path(path))?;
        parser.diagnostics.source_label = Some(path.to_string());
        Ok(parser)
    }
}

#[cfg(feature = "oneio")]
fn add_suffix_to_filename(filename: &str, suffix: &str) -> String {
    match filename.rsplit_once('.') {
        Some((stem, extension)) => format!("{stem}.{suffix}.{extension}"),
        None => format!("{filename}.{suffix}"),
    }
}

impl<R: Read> BgpkitParser<R> {
    /// Creating a new parser from an object that implements [Read] trait.
    pub fn from_reader(reader: R) -> Self {
        BgpkitParser {
            reader,
            core_dump: false,
            filters: vec![],
            options: ParserOptions::default(),
            text_dump_iter: None,
            elem_view_state: Default::default(),
            diagnostics: DiagnosticState::new(None),
        }
    }

    /// This is used in for loop `for item in parser{}`
    pub fn next_record(&mut self) -> Result<MrtRecord, ParserErrorWithBytes> {
        if self.text_dump_iter.is_some() {
            let error = ParserError::Unsupported(
                "text-dump parsers have no MRT record representation; iterate elements instead"
                    .to_string(),
            );
            self.emit_diagnostic_error(&error, None, self.diagnostics.stream_offset);
            return Err(error.into());
        }
        if self.has_diagnostic_sink() {
            return self.next_record_with_diagnostics();
        }
        let parsed = mrt::mrt_record::parse_mrt_record_with_zebra_compat_consumed(&mut self.reader);
        if let Err(error) = &parsed {
            // A framing or body error can consume bytes before it fails; a later count would start
            // from the shifted position. EOF is the one case where nothing was consumed.
            if !matches!(error.error, ParserError::EofExpected) {
                self.elem_view_state.advanced = true;
                self.diagnostics
                    .advance(error.bytes.as_ref().map_or(0, |bytes| bytes.len() as u64));
            }
        }
        let (record, used_zebra_compat, consumed) = parsed?;
        self.diagnostics.observe_record(&record);
        self.diagnostics.advance(consumed as u64);
        if used_zebra_compat {
            self.warn_zebra_compat_once();
        }
        // A caller that consumes records directly has already moved past the point where a total
        // element count describes "this parser"; `count_elems` must refuse rather than report the
        // remainder.
        self.elem_view_state.advanced = true;
        Ok(record)
    }

    fn next_record_with_diagnostics(&mut self) -> Result<MrtRecord, ParserErrorWithBytes> {
        let record_start = self.diagnostics.stream_offset;
        let raw = match mrt::mrt_record::chunk_mrt_record_with_context(&mut self.reader) {
            Ok(raw) => raw,
            Err(err) => {
                if matches!(err.error, ParserError::EofExpected) {
                    return Err(ParserErrorWithBytes {
                        error: err.error,
                        bytes: err.bytes,
                    });
                }
                self.emit_diagnostic_error(&err.error, err.common_header.as_ref(), record_start);
                self.advance_diagnostics_consumed(
                    err.bytes.as_ref().map_or(0, |bytes| bytes.len() as u64),
                );
                self.elem_view_state.advanced = true;
                return Err(ParserErrorWithBytes {
                    error: err.error,
                    bytes: err.bytes,
                });
            }
        };
        let header = raw.common_header;
        let used_zebra_compat = mrt::mrt_record::raw_record_uses_zebra_compat(&raw);
        let consumed = (raw.header_bytes.len() + raw.message_bytes.len()) as u64;
        match raw.clone().parse() {
            Ok(record) => {
                self.diagnostics.observe_record(&record);
                self.emit_diagnostic_warnings(&record, &header, &raw.message_bytes, record_start);
                self.advance_diagnostics_consumed(consumed);
                self.elem_view_state.advanced = true;
                if used_zebra_compat {
                    self.warn_zebra_compat_once();
                }
                Ok(record)
            }
            Err(error) => {
                self.emit_diagnostic_error(&error, Some(&header), record_start);
                self.advance_diagnostics_consumed(consumed);
                self.elem_view_state.advanced = true;
                Err(ParserErrorWithBytes {
                    error,
                    bytes: Some(raw.raw_bytes().to_vec()),
                })
            }
        }
    }

    /// Advance to the next record, skipping records that provably yield no element `filters` keeps.
    ///
    /// A record is skipped when the filter is decidable from bytes already read: the prefix and
    /// address family of a `TABLE_DUMP_V2` RIB record, the peer, timestamp and address family of a
    /// `BGP4MP` record, and the attribute block of either. Skipping such a record returns the same
    /// elements as parsing it and then filtering.
    ///
    /// A record whose match cannot be decided this way is parsed normally, including a malformed
    /// one: a framing or parse error is reported exactly as [`Self::next_record`] reports it.
    fn next_record_prefiltered(&mut self) -> Result<MrtRecord, ParserErrorWithBytes> {
        loop {
            let (header, raw_header, body_len) = match iters::elem_ref::frame_next(self) {
                Ok(framed) => framed,
                Err(failure) => {
                    return Err(ParserErrorWithBytes {
                        error: failure.error,
                        bytes: failure.bytes,
                    })
                }
            };
            // Framing consumed a record, including one the filters skip below. A later count
            // starts from the shifted position, so the parser has advanced either way.
            self.elem_view_state.advanced = true;
            // Record-level predicates: a dump record covers one prefix; an update names one peer
            // and one time in its header. A record whose predicate is not decidable here falls
            // through to the general parser unchanged.
            if iters::elem_ref::record_excluded_by_filters(self, &header, body_len) {
                continue;
            }
            let record = self.parse_framed_record(header, raw_header.as_slice(), body_len)?;
            return Ok(record);
        }
    }

    /// Advance to the next record, serving RIB records from the borrowed element engine.
    ///
    /// `Other` means the record is not a RIB dump record; its bytes are still in the record buffer,
    /// and [`Self::parse_framed_record`] turns them into an owned record.
    pub(crate) fn next_elem_batch(&mut self) -> iters::elem_ref::NextBatch<'_>
    where
        R: std::io::Read,
    {
        iters::elem_ref::next_batch(self)
    }

    /// Parse the record the last [`Self::next_elem_batch`] call left in the record buffer.
    pub(crate) fn parse_framed_record(
        &mut self,
        header: crate::models::CommonHeader,
        raw_header: &[u8],
        body_len: usize,
    ) -> Result<MrtRecord, ParserErrorWithBytes> {
        let body = bytes::Bytes::copy_from_slice(&self.elem_view_state.body_buf[..body_len]);
        let used_zebra_compat =
            matches!(
                header.entry_type,
                crate::models::EntryType::BGP4MP | crate::models::EntryType::BGP4MP_ET
            ) && mrt::messages::bgp4mp::uses_zebra_compat(header.entry_subtype, &body);
        match mrt::mrt_record::parse_mrt_body(header.entry_type as u16, header.entry_subtype, body)
        {
            Ok(message) => {
                // A record that parses is the only one worth warning about: a malformed one is
                // reported as a parse error, and a warning about how it was written would be noise.
                if used_zebra_compat {
                    self.warn_zebra_compat_once();
                }
                let record = MrtRecord {
                    common_header: header,
                    message,
                };
                self.diagnostics.observe_record(&record);
                Ok(record)
            }
            // A core dump must replay as MRT, so the header travels with the body.
            Err(error) => Err(ParserErrorWithBytes {
                error,
                bytes: Some(mrt::frame::assemble_error_bytes(
                    raw_header,
                    &self.elem_view_state.body_buf[..body_len],
                )),
            }),
        }
    }

    /// Advance to the next record this path serves and return a borrowed view over its elements.
    ///
    /// A dump's `RIB_AFI` entry is read straight from the record body. An update's element shares
    /// its record's attribute block, and the next hop is decoded once for the whole record.
    ///
    /// The returned [`RecordElems`] borrows this parser (its reusable record buffer and active
    /// `PeerIndexTable`); drop `RecordElems` before calling `next_record_elems` again.
    ///
    /// # Scope
    ///
    /// Serves `TABLE_DUMP_V2` `RIB_AFI` and IPv4/IPv6 `RIB_GENERIC` records (`PeerIndexTable`
    /// records update the active peer table internally) and `BGP4MP_AS4` message records, for both
    /// dumps and updates. A record this path does not serve at all is skipped silently. An update that yields no element — an
    /// end-of-RIB marker, or a message whose only content is another address family — is returned as
    /// an empty [`RecordElems`] rather than skipped, so a caller can tell "this record carries
    /// nothing" from "the file ended"; [`RecordElems::is_empty`] is the test, and `continue` is the
    /// usual response. A record that would produce elements but is not served here, today a `BGP4MP`
    /// record with 2-byte AS numbers, is skipped and logs one warning naming that reason, so a
    /// caller cannot mistake "this path does not cover this file" for "this file has no
    /// elements"; use [`into_elem_iter`](Self::into_elem_iter) for every record kind. Text-dump
    /// parsers return `None` immediately.
    ///
    /// A parser with filters returns `None` on the first call, reads nothing, and logs one warning:
    /// this path does not apply them, and silently returning unfiltered elements to a caller that
    /// asked for a filter is worse than refusing. Use [`into_elem_iter`](Self::into_elem_iter) when
    /// the parser carries filters.
    pub fn next_record_elems(&mut self) -> Option<RecordElems<'_>> {
        if self.has_diagnostic_sink() {
            self.warn_diagnostics_unsupported_once("next_record_elems");
            return None;
        }
        iters::elem_ref::next_record_elems_impl(self)
    }

    /// Count this parser's elements without materialising them.
    ///
    /// The same elements `into_elem_iter().count()` yields, produced by walking the borrowed batches
    /// entry by entry and, for a record the borrowed view does not serve, by counting the elements
    /// the owned path builds for it. No attribute is decoded for a record the view serves, so this
    /// costs a fraction of a full iteration.
    ///
    /// `None` when this path cannot answer: a text-dump parser, or one carrying filters, which the
    /// borrowed view refuses rather than return unfiltered elements. Use [`Self::into_elem_iter`]
    /// for those.
    pub fn count_elems(&mut self) -> Option<usize> {
        if !self.filters.is_empty() || self.has_diagnostic_sink() {
            return None;
        }
        iters::elem_ref::count_elems(self)
    }
}

impl BgpkitParser<Box<dyn Read + Send>> {
    /// Create a text-dump parser from any reader, with timestamp `0.0`.
    /// Prefer [`BgpkitParser::new_text`] when you have a file path or URL,
    /// as it will infer the timestamp automatically.
    pub fn from_text_reader(
        reader: impl Read + Send + 'static,
    ) -> Result<Self, ParserErrorWithBytes> {
        Self::from_text_reader_with_timestamp(reader, 0.0)
    }

    /// Create a text-dump parser from a reader with an explicit element
    /// timestamp. The parser streams elements lazily — one route line at a
    /// time, constant memory. It has no MRT-record representation.
    pub fn from_text_reader_with_timestamp(
        reader: impl Read + Send + 'static,
        timestamp: f64,
    ) -> Result<Self, ParserErrorWithBytes> {
        let buf_reader = BufReader::new(reader);
        let iter = TextDumpElemIterator::new(buf_reader, timestamp).map_err(ParserError::from)?;
        Ok(BgpkitParser {
            reader: Box::new(std::io::empty()),
            core_dump: false,
            filters: vec![],
            options: ParserOptions::default(),
            text_dump_iter: Some(Box::new(iter)),
            elem_view_state: Default::default(),
            diagnostics: DiagnosticState::new(None),
        })
    }

    /// Create a parser from any reader, auto-detecting MRT vs text dump by
    /// sniffing the first bytes. Timestamp defaults to `0.0` for text dumps.
    pub fn from_auto_reader(
        reader: impl Read + Send + 'static,
    ) -> Result<Self, ParserErrorWithBytes> {
        Self::from_auto_reader_with_timestamp(reader, None)
    }

    /// Create a parser from any reader, auto-detecting MRT vs text dump.
    /// `timestamp` sets the element timestamp for text dumps (`None` → `0.0`);
    /// for filename-based inference, use [`new_auto`](Self::new_auto) instead.
    pub fn from_auto_reader_with_timestamp(
        reader: impl Read + Send + 'static,
        timestamp: Option<f64>,
    ) -> Result<Self, ParserErrorWithBytes> {
        let mut buf_reader = BufReader::new(reader);
        let (is_text, head) = detect_text_dump(&mut buf_reader).map_err(ParserError::from)?;
        if is_text {
            let chained = BufReader::new(Cursor::new(head).chain(buf_reader));
            let ts = timestamp.unwrap_or(0.0);
            let iter = TextDumpElemIterator::new(chained, ts).map_err(ParserError::from)?;
            Ok(BgpkitParser {
                reader: Box::new(std::io::empty()),
                core_dump: false,
                filters: vec![],
                options: ParserOptions::default(),
                text_dump_iter: Some(Box::new(iter)),
                elem_view_state: Default::default(),
                diagnostics: DiagnosticState::new(None),
            })
        } else {
            Ok(BgpkitParser {
                reader: Box::new(Cursor::new(head).chain(buf_reader)),
                core_dump: false,
                filters: vec![],
                options: ParserOptions::default(),
                text_dump_iter: None,
                elem_view_state: Default::default(),
                diagnostics: DiagnosticState::new(None),
            })
        }
    }
}

impl<R> BgpkitParser<R> {
    /// Attach an opt-in diagnostic sink to this parser.
    pub fn with_diagnostic_sink(mut self, sink: Arc<dyn iters::DiagnosticSink>) -> Self {
        self.diagnostics.set_sink(Some(sink));
        self
    }

    /// Replace or clear this parser's diagnostic sink.
    pub fn set_diagnostic_sink(&mut self, sink: Option<Arc<dyn iters::DiagnosticSink>>) {
        self.diagnostics.set_sink(sink);
    }

    /// Set the source label reported in diagnostic `file` fields for readers
    /// created without a path.
    pub fn with_diagnostic_source(mut self, source: impl Into<String>) -> Self {
        self.diagnostics.source_label = Some(source.into());
        self
    }

    pub(crate) fn has_diagnostic_sink(&self) -> bool {
        self.diagnostics.sink.is_some()
    }

    pub(crate) fn warn_diagnostics_unsupported_once(&mut self, api: &str) {
        if self.options.show_warnings && !self.diagnostics.warned_unsupported {
            warn!(
                "{api} does not emit MRT diagnostics; use into_record_iter, into_elem_iter, into_diagnostic_iter, or the recovering iterators when recovering (further calls will not be logged)."
            );
            self.diagnostics.warned_unsupported = true;
        }
    }

    pub(crate) fn emit_diagnostic_error(
        &self,
        error: &ParserError,
        header: Option<&crate::models::CommonHeader>,
        record_offset: u64,
    ) {
        self.diagnostics.emit_error(error, header, record_offset);
    }

    pub(crate) fn emit_diagnostic_warnings(
        &self,
        record: &MrtRecord,
        header: &crate::models::CommonHeader,
        body: &[u8],
        record_offset: u64,
    ) {
        self.diagnostics
            .emit_warnings(record, header, body, record_offset);
    }

    pub(crate) fn advance_diagnostics_consumed(&mut self, consumed: u64) {
        self.diagnostics.advance(consumed);
    }

    pub(crate) fn warn_zebra_compat_once(&mut self) {
        self.options.warn_zebra_compat_once();
    }

    /// See [`ParserOptions::log_parse_error_once`]; iterators stop at the first parse error
    /// when core dumps are enabled.
    pub(crate) fn log_parse_error_once(&mut self, error: &dyn std::fmt::Display) {
        self.options.log_parse_error_once(error, self.core_dump);
    }

    pub fn enable_core_dump(self) -> Self {
        BgpkitParser {
            reader: self.reader,
            core_dump: true,
            filters: self.filters,
            options: self.options,
            text_dump_iter: self.text_dump_iter,
            elem_view_state: self.elem_view_state,
            diagnostics: self.diagnostics,
        }
    }

    pub fn disable_warnings(self) -> Self {
        let mut options = self.options;
        options.show_warnings = false;
        BgpkitParser {
            reader: self.reader,
            core_dump: self.core_dump,
            filters: self.filters,
            options,
            text_dump_iter: self.text_dump_iter,
            elem_view_state: self.elem_view_state,
            diagnostics: self.diagnostics,
        }
    }

    /// Add a filter to the parser by specifying filter type and value as strings.
    ///
    /// This method parses the filter type and value strings to create a [`Filter`] and adds it
    /// to the parser's filter list. For the full list of available filter types and their
    /// formats, see the [`Filter`] struct documentation.
    ///
    /// # Available Filter Types
    ///
    /// - `origin_asn` - Origin AS number (e.g., "12345")
    /// - `origin_asns` - Multiple origin AS numbers, comma-separated (e.g., "12345,67890")
    /// - `prefix` - Exact prefix match (e.g., "192.168.1.0/24")
    /// - `prefix_super` - Match prefix and super-prefixes
    /// - `prefix_sub` - Match prefix and sub-prefixes
    /// - `prefix_super_sub` - Match prefix, super-prefixes, and sub-prefixes
    /// - `prefixes` - Multiple prefixes (e.g., "1.1.1.0/24,8.8.8.0/24")
    /// - `peer_ip` - Peer IP address (e.g., "192.168.1.1")
    /// - `peer_ips` - Multiple peer IPs (e.g., "192.168.1.1,192.168.1.2")
    /// - `peer_asn` - Peer AS number (e.g., "12345")
    /// - `peer_asns` - Multiple peer AS numbers (e.g., "12345,67890")
    /// - `type` - Message type: "a"/"announce" or "w"/"withdraw"
    /// - `ts_start` - Start timestamp (unix timestamp or RFC3339)
    /// - `ts_end` - End timestamp (unix timestamp or RFC3339)
    /// - `as_path` - AS path regex pattern
    /// - `community` - Community regex pattern
    /// - `ip_version` - IP version: "4"/"ipv4" or "6"/"ipv6"
    /// - `otc` - Only-to-customer ASN (RFC 9234); `*` for present, `!*` for absent
    /// - `next_hop` - Next hop IP address; `*`/`!*` for presence
    /// - `origin` - Origin attribute: "igp", "egp", or "incomplete"; `*`/`!*` for presence
    /// - `local_pref` - Local preference value; `*`/`!*` for presence
    /// - `med` - Multi-exit discriminator value; `*`/`!*` for presence
    /// - `atomic` - Atomic aggregate flag: "true"/"false"
    /// - `aggr_asn` - Aggregator ASN; `*`/`!*` for presence
    /// - `aggr_ip` - Aggregator IP address; `*`/`!*` for presence
    /// - `peer_bgp_id` - Peer BGP identifier (router ID); `*`/`!*` for presence
    ///
    /// # Negative Filters
    ///
    /// Most filters support negation by prefixing the value with `!`. For example:
    /// - `origin_asn=!13335` matches elements where origin AS is NOT 13335
    /// - `prefix=!10.0.0.0/8` matches elements where prefix is NOT 10.0.0.0/8
    ///
    /// # Presence Filters
    ///
    /// Optional fields (`Option<T>`) support `*` as a wildcard to check whether a field
    /// is present or absent: `otc=*` matches elements with an OTC value, `otc=!*` matches
    /// elements without one.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use bgpkit_parser::BgpkitParser;
    ///
    /// let parser = BgpkitParser::new("https://spaces.bgpkit.org/parser/update-example.gz")
    ///     .unwrap()
    ///     .add_filter("peer_ip", "185.1.8.65")
    ///     .unwrap()
    ///     .add_filter("type", "w")
    ///     .unwrap();
    ///
    /// for elem in parser {
    ///     println!("{}", elem);
    /// }
    /// ```
    pub fn add_filter(
        self,
        filter_type: &str,
        filter_value: &str,
    ) -> Result<Self, ParserErrorWithBytes> {
        let mut filters = self.filters;
        filters.push(Filter::new(filter_type, filter_value)?);
        Ok(BgpkitParser {
            reader: self.reader,
            core_dump: self.core_dump,
            filters,
            options: self.options,
            text_dump_iter: self.text_dump_iter,
            elem_view_state: self.elem_view_state,
            diagnostics: self.diagnostics,
        })
    }

    /// Add multiple filters to the parser.
    ///
    /// This method extends the existing filters with the provided slice of filters.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use bgpkit_parser::BgpkitParser;
    /// use bgpkit_parser::parser::Filter;
    ///
    /// let filters = vec![
    ///     Filter::new("peer_ip", "185.1.8.65").unwrap(),
    ///     Filter::new("type", "w").unwrap(),
    /// ];
    ///
    /// let parser = BgpkitParser::new("https://spaces.bgpkit.org/parser/update-example.gz")
    ///     .unwrap()
    ///     .add_filters(&filters);
    /// ```
    pub fn add_filters(mut self, filters: &[Filter]) -> Self {
        self.filters.extend(filters.iter().cloned());
        self
    }

    /// Set filters directly, replacing any existing filters.
    ///
    /// This method allows passing a pre-built `Vec<Filter>` directly to the parser,
    /// bypassing the need to parse filter strings. This is useful when you want to
    /// build filter specifications independently and reuse them across multiple parsers.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use bgpkit_parser::BgpkitParser;
    /// use bgpkit_parser::parser::Filter;
    ///
    /// // Build filters independently
    /// let filters = vec![
    ///     Filter::new("peer_ip", "185.1.8.65").unwrap(),
    ///     Filter::new("type", "w").unwrap(),
    /// ];
    ///
    /// // Apply to multiple parsers (no manual clone needed)
    /// let parser1 = BgpkitParser::new("https://spaces.bgpkit.org/parser/update-example.gz")
    ///     .unwrap()
    ///     .with_filters(&filters);
    ///
    /// let parser2 = BgpkitParser::new("https://spaces.bgpkit.org/parser/update-example.gz")
    ///     .unwrap()
    ///     .with_filters(&filters);
    /// ```
    pub fn with_filters(mut self, filters: &[Filter]) -> Self {
        self.filters = filters.to_vec();
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Asn;

    // Downloads a file from archive.routeviews.org, so it fails wherever that host is unreachable or
    // slow, which has nothing to do with this crate. Run it deliberately with `--ignored`.
    #[test]
    #[ignore = "downloads from archive.routeviews.org"]
    fn test_new_with_reader() {
        // bzip2 reader for a compressed file
        let reader = oneio::get_reader("http://archive.routeviews.org/route-views.ny/bgpdata/2023.02/UPDATES/updates.20230215.0630.bz2").unwrap();
        assert_eq!(
            12683,
            BgpkitParser::from_reader(reader).into_elem_iter().count()
        );

        // remote reader for an uncompressed updates file
        let reader = oneio::get_reader("https://spaces.bgpkit.org/parser/update-example").unwrap();
        assert_eq!(
            8160,
            BgpkitParser::from_reader(reader).into_elem_iter().count()
        );
    }

    #[test]
    fn test_new_resumable_http() {
        let parser =
            BgpkitParser::new_resumable_http("https://spaces.bgpkit.org/parser/update-example.gz")
                .unwrap();
        assert_eq!(8160, parser.into_elem_iter().count());
    }

    #[test]
    fn test_new_cached_with_reader() {
        let url = "https://spaces.bgpkit.org/parser/update-example.gz";
        let parser = BgpkitParser::new_cached(url, "/tmp/bgpkit-parser-tests")
            .unwrap()
            .enable_core_dump()
            .disable_warnings();
        let count = parser.into_elem_iter().count();
        assert_eq!(8160, count);
        let parser = BgpkitParser::new_cached(url, "/tmp/bgpkit-parser-tests").unwrap();
        let count = parser.into_elem_iter().count();
        assert_eq!(8160, count);
    }

    #[test]
    fn test_add_suffix_to_filename() {
        // Test with a filename that has dots
        let filename = "example.txt";
        let suffix = "suffix";
        let result = add_suffix_to_filename(filename, suffix);
        assert_eq!(result, "example.suffix.txt");

        // Test with a filename that has multiple dots
        let filename = "example.tar.gz";
        let suffix = "suffix";
        let result = add_suffix_to_filename(filename, suffix);
        assert_eq!(result, "example.tar.suffix.gz");

        // Test with a filename that has no dots
        let filename = "example";
        let suffix = "suffix";
        let result = add_suffix_to_filename(filename, suffix);
        assert_eq!(result, "example.suffix");

        // Test with an empty filename
        let filename = "";
        let suffix = "suffix";
        let result = add_suffix_to_filename(filename, suffix);
        assert_eq!(result, ".suffix");

        // Test with an empty suffix
        let filename = "example.txt";
        let suffix = "";
        let result = add_suffix_to_filename(filename, suffix);
        assert_eq!(result, "example..txt");
    }

    #[test]
    fn test_with_filters() {
        let url = "https://spaces.bgpkit.org/parser/update-example.gz";

        // Build filters independently
        let filters = vec![
            Filter::new("peer_ip", "185.1.8.65").unwrap(),
            Filter::new("type", "w").unwrap(),
        ];

        // Test with_filters - sets filters directly
        let parser = BgpkitParser::new(url).unwrap().with_filters(&filters);
        let count = parser.into_elem_iter().count();

        // peer 185.1.8.65 has 3393 total, 132 withdrawals
        assert_eq!(count, 132);

        // Test that with_filters replaces existing filters
        let filters1 = vec![Filter::new("peer_ip", "185.1.8.65").unwrap()];
        let filters2 = vec![Filter::new("peer_ip", "185.1.8.50").unwrap()];

        let parser = BgpkitParser::new(url)
            .unwrap()
            .with_filters(&filters1)
            .with_filters(&filters2); // Should replace filters1
        let count = parser.into_elem_iter().count();

        // peer 185.1.8.50 has 1563 elements
        assert_eq!(count, 1563);
    }

    #[test]
    fn test_add_filters() {
        let url = "https://spaces.bgpkit.org/parser/update-example.gz";

        // Build filters independently
        let filters = vec![
            Filter::new("peer_ip", "185.1.8.65").unwrap(),
            Filter::new("type", "w").unwrap(),
        ];

        // Test add_filters - extends existing filters
        let parser = BgpkitParser::new(url).unwrap().add_filters(&filters);
        let count = parser.into_elem_iter().count();

        // peer 185.1.8.65 has 3393 total, 132 withdrawals
        assert_eq!(count, 132);

        // Test combining add_filter and add_filters
        let parser = BgpkitParser::new(url)
            .unwrap()
            .add_filter("peer_ip", "185.1.8.65")
            .unwrap()
            .add_filters(&[Filter::new("type", "w").unwrap()]);
        let count = parser.into_elem_iter().count();
        assert_eq!(count, 132);
    }

    #[test]
    fn test_with_filters_empty() {
        let url = "https://spaces.bgpkit.org/parser/update-example.gz";

        // Test with empty filters - should return all elements
        let parser = BgpkitParser::new(url).unwrap().with_filters(&[]);
        let count = parser.into_elem_iter().count();

        // Total elements in the file
        assert_eq!(count, 8160);
    }

    #[test]
    fn test_add_filters_empty() {
        let url = "https://spaces.bgpkit.org/parser/update-example.gz";

        // Test adding empty filters - should not change behavior
        let parser = BgpkitParser::new(url)
            .unwrap()
            .add_filter("peer_ip", "185.1.8.65")
            .unwrap()
            .add_filters(&[]);
        let count = parser.into_elem_iter().count();

        // peer 185.1.8.65 has 3393 elements
        assert_eq!(count, 3393);
    }

    #[test]
    fn test_with_filters_reuse() {
        let url = "https://spaces.bgpkit.org/parser/update-example.gz";

        // Build filters once
        let filters = vec![
            Filter::new("peer_ip", "185.1.8.65").unwrap(),
            Filter::new("type", "w").unwrap(),
        ];

        // Apply to multiple parsers (simulating reuse pattern - no clone needed)
        let parser1 = BgpkitParser::new(url).unwrap().with_filters(&filters);
        let count1 = parser1.into_elem_iter().count();

        let parser2 = BgpkitParser::new(url).unwrap().with_filters(&filters);
        let count2 = parser2.into_elem_iter().count();

        // Both should have same count: 132 withdrawals from peer 185.1.8.65
        assert_eq!(count1, 132);
        assert_eq!(count2, 132);
    }

    #[test]
    fn test_from_text_reader_inline() {
        let dump = "BGP table version is 1, local router ID is 1.2.3.4, vrf id 0\n\
Default local pref 100, local AS 65001\n\n\
    Network          Next Hop            Metric LocPrf Weight Path\n\
 *> 1.0.0.0/24       10.0.0.1                 0             0 13335 i\n";
        let parser =
            BgpkitParser::from_text_reader(dump.as_bytes()).expect("inline text-dump parse");
        let elems: Vec<_> = parser.into_elem_iter().collect();
        assert_eq!(elems.len(), 1);
        assert_eq!(elems[0].prefix.prefix.to_string(), "1.0.0.0/24");
        assert_eq!(elems[0].peer_ip.to_string(), "1.2.3.4");
        assert_eq!(u32::from(elems[0].peer_asn), 65001);
        assert_eq!(elems[0].origin_asns, Some(vec![Asn::from(13335u32)]));
    }

    #[test]
    fn test_from_auto_reader_detects_text() {
        let dump = "BGP table version is 1, local router ID is 1.2.3.4, vrf id 0\n\
Default local pref 100, local AS 65001\n\n\
    Network          Next Hop            Metric LocPrf Weight Path\n\
 *> 1.0.0.0/24       10.0.0.1                 0             0 13335 i\n";
        let parser = BgpkitParser::from_auto_reader(dump.as_bytes()).expect("auto-detect parse");
        let elems: Vec<_> = parser.into_elem_iter().collect();
        assert_eq!(elems.len(), 1);
        assert_eq!(elems[0].origin_asns, Some(vec![Asn::from(13335u32)]));
    }

    #[test]
    fn test_from_auto_reader_detects_mrt() {
        // A few zero bytes — not a text dump, so auto-detect should fall
        // through to the MRT path (which will then hit EOF cleanly).
        let data: Vec<u8> = vec![0x00u8; 16];
        let parser =
            BgpkitParser::from_auto_reader(std::io::Cursor::new(data)).expect("auto-detect parse");
        let count = parser.into_elem_iter().count();
        assert_eq!(count, 0);
    }

    #[test]
    fn test_text_dump_parser_with_filter() {
        let dump = "BGP table version is 1, local router ID is 1.2.3.4, vrf id 0\n\
Default local pref 100, local AS 65001\n\n\
    Network          Next Hop            Metric LocPrf Weight Path\n\
 *> 1.0.0.0/24       10.0.0.1                 0             0 13335 i\n\
 *> 8.8.8.0/24       10.0.0.2                 0             0 15169 i\n";
        let parser = BgpkitParser::from_text_reader(dump.as_bytes())
            .unwrap()
            .add_filter("origin_asn", "13335")
            .unwrap();
        let elems: Vec<_> = parser.into_elem_iter().collect();
        assert_eq!(elems.len(), 1);
        assert_eq!(elems[0].prefix.prefix.to_string(), "1.0.0.0/24");
    }

    #[test]
    fn test_text_dump_next_record_errors() {
        let dump = "BGP table version is 1, local router ID is 1.2.3.4, vrf id 0\n\
Default local pref 100, local AS 65001\n\n\
    Network          Next Hop            Metric LocPrf Weight Path\n\
 *> 1.0.0.0/24       10.0.0.1                 0             0 13335 i\n";
        let mut parser =
            BgpkitParser::from_text_reader(dump.as_bytes()).expect("inline text-dump parse");
        assert!(parser.next_record().is_err());
    }

    #[test]
    fn test_text_dump_record_iter_terminates() {
        // Calling into_record_iter on a text-dump parser should yield 0
        // records immediately, not spin forever on Unsupported errors.
        let dump = "BGP table version is 1, local router ID is 1.2.3.4, vrf id 0\n\
Default local pref 100, local AS 65001\n\n\
    Network          Next Hop            Metric LocPrf Weight Path\n\
 *> 1.0.0.0/24       10.0.0.1                 0             0 13335 i\n";
        let parser =
            BgpkitParser::from_text_reader(dump.as_bytes()).expect("inline text-dump parse");
        assert_eq!(parser.into_record_iter().count(), 0);
    }
}
