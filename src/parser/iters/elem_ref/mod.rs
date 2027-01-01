#![forbid(unsafe_code)]
/*!
Borrowed element views over the records this path serves: `TABLE_DUMP_V2` `RIB_AFI` and
IPv4/IPv6 `RIB_GENERIC` entries and `BGP4MP_AS4` updates.

[`BgpkitParser::next_record_elems`](crate::BgpkitParser::next_record_elems) reads one record body
into a reusable buffer owned by the parser and lends a [`RecordElems`] batch over its RIB entries.
Each [`ElemRef`] yielded by [`RecordElems::iter`] borrows directly from the record body and the
active peer index table. Its accessors decode on demand. An update's next hop is decoded once for
the whole record; a dump entry's `MP_REACH_NLRI` next hop is decoded per call and allocates, and
materialising an element allocates its AS path and communities.
*/

mod element;
mod update;
mod view;

pub use element::ElemRef;
pub use view::*;

use update::{fill_update_entries, parse_peer_index_vec, update_record_elems};
use view::{mp_reach_next_hop, scan_attr_block, AttrBlockScan};

use crate::error::ParserError;
use crate::models::{
    get_deprecated_attr_type, Afi, AsPath, AsPathSegment, Asn, AsnLength, AttrFlags, AttrRaw,
    AttrType, Bgp4MpType, BgpIdentifier, CommonHeader, ElemType, ExtendedCommunity, LargeCommunity,
    MetaCommunity, NetworkPrefix, Origin, Peer, Safi,
};
use crate::parser::iters::handle_record_parse_error;
use crate::parser::mrt::frame::{assemble_error_bytes, FrameError, Framer};
use crate::parser::mrt::messages::table_dump_v2::validate_rib_afi_entry_frames;
use crate::parser::mrt::mrt_header::HeaderBuf;
use crate::parser::{BgpkitParser, ElemError, ReadUtils};
use crate::BgpElem;
use bytes::Bytes;
use ipnet::IpNet;
use log::{error, warn};
use std::cell::Cell;
use std::io::Read;
use std::net::IpAddr;
use zerocopy::big_endian::U32 as BeU32;
use zerocopy::FromBytes;

const AS_PATH_AS_SET: u8 = 1;
const AS_PATH_AS_SEQUENCE: u8 = 2;
const AS_PATH_CONFED_SEQUENCE: u8 = 3;
const AS_PATH_CONFED_SET: u8 = 4;

use crate::parser::mrt::frame::{
    FLAG_ADD_PATH, FLAG_AFI_IPV6, FLAG_ATTR_ADD_PATH, FLAG_SAFI_MULTICAST,
};
/// Set for an element of a `BGP4MP` update. A dump's entry decodes `NEXT_HOP` with the record's
/// family; an update's `NEXT_HOP` is always the IPv4 address RFC 4271 defines.
const FLAG_UPDATE: u8 = 1 << 3;
/// Set for an element whose prefix came from `MP_REACH_NLRI` or `MP_UNREACH_NLRI`.
const FLAG_MP_NLRI: u8 = 1 << 4;
/// Set on every element of an UPDATE that carried classic IPv4 announced NLRI bytes.
const FLAG_CLASSIC_ANNOUNCED: u8 = 1 << 6;

// One `u8` carries the frame bits and the element-kind bits, so they must not overlap.
const _: () = assert!(
    FLAG_UPDATE
        & (FLAG_AFI_IPV6
            | FLAG_SAFI_MULTICAST
            | FLAG_ADD_PATH
            | FLAG_MP_NLRI
            | FLAG_CLASSIC_ANNOUNCED)
        == 0
);
const _: () = assert!(
    FLAG_CLASSIC_ANNOUNCED & (FLAG_AFI_IPV6 | FLAG_SAFI_MULTICAST | FLAG_ADD_PATH | FLAG_MP_NLRI)
        == 0
);
const _: () = assert!(FLAG_MP_NLRI & (FLAG_AFI_IPV6 | FLAG_SAFI_MULTICAST | FLAG_ADD_PATH) == 0);

/// The two effective next hops an update's elements can carry.
#[derive(Clone, Copy, Default)]
pub(crate) struct UpdateNextHops {
    /// `NEXT_HOP` for classic IPv4 NLRI, falling back to the MP_REACH next hop.
    pub(crate) classic: Option<IpAddr>,
    /// `MP_REACH_NLRI` next hop for its prefixes, falling back to `NEXT_HOP`.
    pub(crate) mp: Option<IpAddr>,
}

const SLOT_UNSCANNED: u64 = u64::MAX;
const SLOT_ABSENT: u64 = u64::MAX - 1;
const SLOT_MERGED: u64 = u64::MAX - 2;

/// Reusable parser-owned state backing [`BgpkitParser::next_record_elems`].
///
/// All buffers start empty (`0` heap capacity) so parsers that never call `next_record_elems`
/// pay no allocation overhead.
#[derive(Default)]
pub(crate) struct ElemViewState {
    /// Reusable buffer holding the wire body of the active MRT record.
    ///
    /// The buffer keeps its allocation across records; the active record body is
    /// `&body_buf[..active_len]`.
    pub(crate) body_buf: Vec<u8>,
    /// Shared framing: common header plus the body read into `body_buf`.
    pub(crate) framer: Framer,
    /// Active `TABLE_DUMP_V2` `PeerIndexTable` indexed directly by wire `peer_index`.
    peers: Option<Vec<Peer>>,
    /// NLRI of the `BGP4MP` update the current [`RecordElems`] batch covers.
    pub(crate) update_entries: Vec<UpdateEntry>,
    /// Byte range of that update's attribute block inside `body_buf`, filled by the walk that also
    /// produced `update_entries` so no record is decoded twice.
    pub(crate) update_attrs: (usize, usize),
    /// The next hops that update's elements use, decoded by the same walk.
    pub(crate) update_next_hops: UpdateNextHops,
    /// Declared and present body lengths when that update's BGP header overstates the record, so
    /// the served batch can report the truncation once.
    pub(crate) update_truncated: Option<(usize, usize)>,
    /// Whether that update's BGP marker is invalid, so the served batch can report it once.
    pub(crate) update_bad_marker: bool,
    /// Elements belonging to records this view does not serve, counted by the owned path so a
    /// caller that only counts gets the same total as `into_elem_iter`.
    pub(crate) unserved_elems: usize,
    /// Total a completed [`count_elems`] returned, so asking twice cannot add the accumulated
    /// `unserved_elems` a second time or report an exhausted parser as zero elements.
    pub(crate) counted_elems: Option<usize>,
    /// Set once a record has been framed for iteration, so `count_elems` can refuse to answer for a
    /// parser that was already read from.
    pub(crate) advanced: bool,
    /// Set once EOF or a non-recoverable framing/core-dump error ends iteration.
    finished: bool,
}

/// Count the elements this parser reads, without materialising them.
///
/// A served record is counted entry by entry over the borrowed batch, which decodes no attribute.
/// A record the view does not serve is parsed by the owned path and counted from its elements, so
/// the total matches `into_elem_iter().count()`.
pub(crate) fn count_elems<R: Read>(parser: &mut BgpkitParser<R>) -> Option<usize> {
    // A text dump carries elements this path never frames.
    if parser.text_dump_iter.is_some() {
        return None;
    }
    // Counting consumes the records, so a second call would see nothing left and still add the
    // accumulated `unserved_elems`. Answer from the first pass instead.
    if let Some(counted) = parser.elem_view_state.counted_elems {
        return Some(counted);
    }
    // A parser that already yielded records can only report the remainder, which is not the number
    // its caller asked for. Refuse rather than return a smaller answer that looks authoritative.
    if parser.elem_view_state.advanced {
        return None;
    }
    let mut total = 0usize;
    while let Some(batch) = next_record_elems_impl(parser) {
        total += batch.iter().count();
    }
    let total = total + std::mem::take(&mut parser.elem_view_state.unserved_elems);
    parser.elem_view_state.counted_elems = Some(total);
    Some(total)
}

/// Whether a `GEO_PEER_TABLE` body decodes, decided by the owned parser so the RFC 6397 layout has
/// one owner.
fn validate_geo_peer_table(data: &[u8]) -> Result<(), ParserError> {
    crate::parser::mrt::messages::table_dump_v2::geo_peer_table::parse_geo_peer_table(
        &mut bytes::Bytes::copy_from_slice(data),
    )
    .map(|_| ())
}

/// Frame the next record, returning owned framing metadata and leaving the body in
/// `elem_view_state.body_buf`, so no borrow outlives the call.
pub(crate) fn frame_next<R: Read>(
    parser: &mut BgpkitParser<R>,
) -> Result<(CommonHeader, HeaderBuf, usize), FrameError> {
    let framed = {
        let state = &mut parser.elem_view_state;
        state.framer.next(&mut parser.reader, &mut state.body_buf)
    };
    match framed {
        Ok(frame) => {
            let consumed = (frame.raw_header.as_slice().len() + frame.body.len()) as u64;
            parser.diagnostics.advance(consumed);
            Ok((frame.header, frame.raw_header, frame.body.len()))
        }
        Err(failure) => {
            if !matches!(failure.error, ParserError::EofExpected) {
                parser
                    .diagnostics
                    .advance(failure.bytes.as_ref().map_or(0, |bytes| bytes.len() as u64));
            }
            Err(failure)
        }
    }
}

/// Frame the next record, consuming the peer index and geo peer tables into the state.
///
/// Every path that reads frames starts this way: frame a record, report a framing failure, and let
/// the two table record kinds fill the state without reaching the caller. `None` means end of input.
pub(crate) fn frame_body_record<R: Read>(
    parser: &mut BgpkitParser<R>,
) -> Option<(CommonHeader, HeaderBuf, usize)> {
    use crate::parser::mrt::frame::{classify, RecordKind};

    loop {
        let (header, raw_header, body_len) = match frame_next(parser) {
            Ok(framed) => framed,
            Err(failure) => {
                if matches!(failure.error, ParserError::EofExpected) {
                    parser.elem_view_state.finished = true;
                    return None;
                }
                if !handle_record_parse_error(parser, failure.error, failure.bytes) {
                    parser.elem_view_state.finished = true;
                    return None;
                }
                continue;
            }
        };
        let body = &parser.elem_view_state.body_buf[..body_len];
        match classify(&header, body) {
            RecordKind::PeerIndex => match parse_peer_index_vec(body) {
                Ok(peers) => {
                    parser.diagnostics.set_peer_table(&peers);
                    parser.elem_view_state.peers = Some(peers);
                }
                Err(err) => {
                    let raw = parser
                        .core_dump
                        .then(|| assemble_error_bytes(raw_header.as_slice(), body));
                    if !handle_record_parse_error(parser, err, raw) {
                        parser.elem_view_state.finished = true;
                        return None;
                    }
                }
            },
            RecordKind::GeoPeer => {
                let body = &parser.elem_view_state.body_buf[..body_len];
                if let Err(err) = validate_geo_peer_table(body) {
                    let raw = parser
                        .core_dump
                        .then(|| assemble_error_bytes(raw_header.as_slice(), body));
                    if !handle_record_parse_error(parser, err, raw) {
                        parser.elem_view_state.finished = true;
                        return None;
                    }
                }
            }
            _ => return Some((header, raw_header, body_len)),
        }
    }
}

/// Whether a filter set proves this record yields no matching element.
///
/// Both record paths ask the same question of the same bytes: the header names the prefix for a dump
/// record and the peer and time for an update, and `attr_scan` decides an origin predicate. A record
/// this cannot decide is not excluded.
pub(crate) fn record_excluded_by_filters<R: Read>(
    parser: &BgpkitParser<R>,
    header: &CommonHeader,
    body_len: usize,
) -> bool {
    use crate::parser::mrt::frame::{classify, RecordKind};

    let body = &parser.elem_view_state.body_buf[..body_len];
    match classify(header, body) {
        RecordKind::Rib {
            prefix,
            flags,
            entries_offset,
            ..
        } => {
            crate::parser::filter::rib_record_excluded(&parser.filters, &prefix)
                || crate::parser::attr_scan::rib_record_excluded(
                    &parser.filters,
                    body,
                    entries_offset,
                    flags,
                )
        }
        RecordKind::Bgp4Mp {
            peer_ip,
            peer_asn,
            timestamp,
        } => {
            crate::parser::filter::peer_excludes_record(&parser.filters, &peer_ip, &peer_asn)
                || crate::parser::filter::timestamp_excludes_record(&parser.filters, timestamp)
                || crate::parser::attr_scan::bgp4mp_record_excluded(
                    &parser.filters,
                    body,
                    header.entry_subtype,
                )
        }
        RecordKind::PeerIndex | RecordKind::GeoPeer | RecordKind::Other => false,
    }
}

/// What the borrowed element engine produced for the next record.
pub(crate) enum NextBatch<'a> {
    /// A RIB record's elements, borrowed from the parser's record buffer.
    Rib(RecordElems<'a>),
    /// A record this engine does not serve. Its body is still in the parser's buffer, untouched.
    Other {
        header: CommonHeader,
        raw_header: crate::parser::mrt::mrt_header::HeaderBuf,
        body_len: usize,
    },
    /// End of input.
    End,
}

/// Advance to the next record and report whether the borrowed element engine can serve it.
///
/// Unlike [`next_record_elems_impl`], this stops at the first record the engine cannot serve
/// instead of skipping it, so a caller can hand that record to the owned path.
pub(crate) fn next_batch<R: Read>(parser: &mut BgpkitParser<R>) -> NextBatch<'_> {
    use crate::parser::mrt::frame::{classify, RecordKind};

    if parser.text_dump_iter.is_some() || parser.elem_view_state.finished {
        return NextBatch::End;
    }

    loop {
        let (header, raw_header, body_len) = match frame_body_record(parser) {
            Some(framed) => framed,
            None => return NextBatch::End,
        };
        parser.elem_view_state.advanced = true;
        // The same predicates the owned path applies, so a filtered run keeps the skips it had
        // before it moved onto the framed path.
        if record_excluded_by_filters(parser, &header, body_len) {
            continue;
        }
        match classify(&header, &parser.elem_view_state.body_buf[..body_len]) {
            RecordKind::Rib {
                prefix,
                entry_count,
                flags,
                entries_offset,
            } => {
                if parser.elem_view_state.peers.is_none() {
                    error!("{}", ElemError::MissingPeerTable);
                    continue;
                }
                let is_add_path = (flags & FLAG_ADD_PATH) != 0;
                if validate_rib_afi_entry_frames(
                    &parser.elem_view_state.body_buf[entries_offset..body_len],
                    is_add_path,
                    entry_count,
                )
                .is_err()
                {
                    // A truncated entry list is a record-level parse error: hand the record to the
                    // owned path so it goes through the same error handling as any other bad record.
                    return NextBatch::Other {
                        header,
                        raw_header,
                        body_len,
                    };
                }
                let state = &mut parser.elem_view_state;
                // Checked above; the empty fallback keeps the borrow local and cannot panic.
                let peers = state.peers.as_deref().unwrap_or(&[]);
                let entries_bytes = &state.body_buf[entries_offset..body_len];
                return NextBatch::Rib(RecordElems::rib(
                    header,
                    entries_bytes,
                    peers,
                    prefix,
                    entry_count,
                    flags,
                ));
            }
            // Hand the record back untouched: the caller owns the fallback and its error handling.
            RecordKind::Bgp4Mp { .. } | RecordKind::Other => {
                return NextBatch::Other {
                    header,
                    raw_header,
                    body_len,
                }
            }
            // `frame_body_record` consumes both table kinds before returning.
            RecordKind::PeerIndex | RecordKind::GeoPeer => continue,
        }
    }
}

pub(crate) fn next_record_elems_impl<R: Read>(
    parser: &mut BgpkitParser<R>,
) -> Option<RecordElems<'_>> {
    use crate::parser::mrt::frame::{bgp4mp_is_update, classify, RecordKind};

    if parser.text_dump_iter.is_some() || parser.elem_view_state.finished {
        return None;
    }
    if !parser.filters.is_empty() {
        parser.options.warn_view_filters_once();
        return None;
    }

    enum Framed {
        Rib {
            header: CommonHeader,
            prefix: NetworkPrefix,
            entry_count: u16,
            flags: u8,
            entries_offset: usize,
            body_len: usize,
        },
        Update {
            header: CommonHeader,
            peer_ip: IpAddr,
            peer_asn: Asn,
            timestamp: f64,
            body_len: usize,
        },
    }

    let framed = loop {
        let (common_header, raw_header, body_len) = frame_body_record(parser)?;
        parser.elem_view_state.advanced = true;
        let kind = classify(&common_header, &parser.elem_view_state.body_buf[..body_len]);
        match kind {
            RecordKind::Rib {
                prefix,
                entry_count,
                flags,
                entries_offset,
            } => {
                if parser.elem_view_state.peers.is_none() {
                    error!("{}", ElemError::MissingPeerTable);
                    continue;
                }
                let is_add_path = (flags & FLAG_ADD_PATH) != 0;
                if validate_rib_afi_entry_frames(
                    &parser.elem_view_state.body_buf[entries_offset..body_len],
                    is_add_path,
                    entry_count,
                )
                .is_err()
                {
                    match parser.parse_framed_record(common_header, raw_header.as_slice(), body_len)
                    {
                        Ok(record) => {
                            parser.elem_view_state.unserved_elems +=
                                crate::Elementor::default().record_to_elems(record).len();
                        }
                        Err(failure) => {
                            if !handle_record_parse_error(parser, failure.error, failure.bytes) {
                                parser.elem_view_state.finished = true;
                                return None;
                            }
                        }
                    }
                    continue;
                }
                break Framed::Rib {
                    header: common_header,
                    prefix,
                    entry_count,
                    flags,
                    entries_offset,
                    body_len,
                };
            }
            RecordKind::Bgp4Mp {
                peer_ip,
                peer_asn,
                timestamp,
            } => {
                // Support is decided from the header. The walk then runs here, once, and its result
                // is kept in the state so the batch can be built without decoding again.
                let subtype = common_header.entry_subtype;
                let as4 = matches!(
                    Bgp4MpType::try_from(subtype),
                    Ok(Bgp4MpType::MessageAs4)
                        | Ok(Bgp4MpType::MessageAs4Local)
                        | Ok(Bgp4MpType::MessageAs4Addpath)
                        | Ok(Bgp4MpType::MessageLocalAs4Addpath)
                );
                let would_yield =
                    bgp4mp_is_update(subtype, &parser.elem_view_state.body_buf[..body_len]);
                let walked = if as4 && would_yield {
                    let state = &mut parser.elem_view_state;
                    let body = &state.body_buf[..body_len];
                    let filled = fill_update_entries(body, subtype, &mut state.update_entries);
                    // Every record this walk serves overwrites the field before it is read, and the
                    // read takes it, so a value cannot describe a later record.
                    filled.map(|filled| {
                        if filled.classic_announced {
                            for entry in &mut state.update_entries {
                                entry.flags |= FLAG_CLASSIC_ANNOUNCED;
                            }
                        }
                        let offset =
                            filled.attrs.as_ptr() as usize - state.body_buf.as_ptr() as usize;
                        state.update_attrs = (offset, filled.attrs.len());
                        state.update_next_hops = UpdateNextHops {
                            classic: filled.next_hop,
                            mp: filled.mp_next_hop,
                        };
                        state.update_truncated = filled.truncated_message;
                        state.update_bad_marker = filled.bad_marker;
                    })
                } else {
                    None
                };
                if walked.is_none() {
                    // A record the view cannot read is either a parse error or a record kind it
                    // does not serve. The owned parser answers which: its error goes through the
                    // same handler, and only a record it parses cleanly is a scope limit.
                    match parser.parse_framed_record(common_header, raw_header.as_slice(), body_len)
                    {
                        Ok(record) if as4 && would_yield => {
                            parser.elem_view_state.unserved_elems +=
                                crate::Elementor::default().record_to_elems(record).len();
                            // The owned path parses it, so the failure is in this walk; say so
                            // rather than drop the record in silence.
                            error!(
                                "next_record_elems could not read a BGP4MP update the parser accepts; use into_elem_iter for this file"
                            );
                        }
                        Ok(record) if !as4 && would_yield => {
                            parser
                                .options
                                .warn_view_scope_once("BGP4MP record with 2-byte AS numbers");
                            parser.elem_view_state.unserved_elems +=
                                crate::Elementor::default().record_to_elems(record).len();
                        }
                        Ok(_) => {}
                        Err(failure) => {
                            if !handle_record_parse_error(parser, failure.error, failure.bytes) {
                                parser.elem_view_state.finished = true;
                                return None;
                            }
                        }
                    }
                    continue;
                }
                break Framed::Update {
                    header: common_header,
                    peer_ip,
                    peer_asn,
                    timestamp,
                    body_len,
                };
            }
            // `frame_body_record` consumes both table kinds before returning.
            RecordKind::PeerIndex | RecordKind::GeoPeer => continue,
            RecordKind::Other => {
                match parser.parse_framed_record(common_header, raw_header.as_slice(), body_len) {
                    Ok(record) => {
                        parser.options.warn_view_scope_once("other");
                        parser.elem_view_state.unserved_elems +=
                            crate::Elementor::default().record_to_elems(record).len();
                    }
                    Err(failure) => {
                        if !handle_record_parse_error(parser, failure.error, failure.bytes) {
                            parser.elem_view_state.finished = true;
                            return None;
                        }
                    }
                }
                continue;
            }
        }
    };

    match framed {
        Framed::Rib {
            header,
            prefix,
            entry_count,
            flags,
            entries_offset,
            body_len,
        } => {
            let state = &mut parser.elem_view_state;
            // Checked before breaking out of the frame loop; the fallback cannot panic.
            let peers = state.peers.as_deref().unwrap_or(&[]);
            let entries_bytes = &state.body_buf[entries_offset..body_len];
            Some(RecordElems::rib(
                header,
                entries_bytes,
                peers,
                prefix,
                entry_count,
                flags,
            ))
        }
        Framed::Update {
            header,
            peer_ip,
            peer_asn,
            timestamp,
            body_len,
        } => {
            let record = update_record_elems(
                &mut parser.elem_view_state,
                body_len,
                header,
                peer_ip,
                peer_asn,
                timestamp,
            );
            if record.is_none() {
                // The header said this record yields elements but the walk could not read it, so it
                // is reported once instead of dropped in silence.
                error!(
                    "next_record_elems could not read a BGP4MP update the parser accepts; use into_elem_iter for this file"
                );
            }
            record
        }
    }
}

/// A borrowed batch of elements from one MRT record.
///
/// Holds a mutable borrow of the [`BgpkitParser`] (its reusable record buffer, and the active peer
/// table for a dump); drop it before advancing the parser to the next record.
pub struct RecordElems<'a> {
    header: CommonHeader,
    source: RecordSource<'a>,
}

/// Where a [`RecordElems`] batch takes its elements from.
enum RecordSource<'a> {
    /// `TABLE_DUMP_V2` RIB record (`RIB_AFI` or `RIB_GENERIC`): one prefix, and entries that name
    /// a peer and carry attributes.
    Rib {
        entries_bytes: &'a [u8],
        peers: &'a [Peer],
        prefix: NetworkPrefix,
        entry_count: u16,
        flags: u8,
    },
    /// `BGP4MP` update: one attribute block, the NLRI this record announced or withdrew, and the
    /// next hop for its classic and MP_REACH_NLRI elements.
    Update {
        entries: &'a [UpdateEntry],
        attrs: &'a [u8],
        next_hops: UpdateNextHops,
        peer_ip: IpAddr,
        peer_asn: Asn,
        timestamp: f64,
    },
}

impl<'a> RecordElems<'a> {
    #[inline]
    pub(crate) fn rib(
        header: CommonHeader,
        entries_bytes: &'a [u8],
        peers: &'a [Peer],
        prefix: NetworkPrefix,
        entry_count: u16,
        flags: u8,
    ) -> Self {
        RecordElems {
            header,
            source: RecordSource::Rib {
                entries_bytes,
                peers,
                prefix,
                entry_count,
                flags,
            },
        }
    }

    #[inline]
    pub(crate) fn update(
        header: CommonHeader,
        entries: &'a [UpdateEntry],
        attrs: &'a [u8],
        peer_ip: IpAddr,
        peer_asn: Asn,
        timestamp: f64,
        next_hops: UpdateNextHops,
    ) -> Self {
        RecordElems {
            header,
            source: RecordSource::Update {
                entries,
                attrs,
                peer_ip,
                peer_asn,
                timestamp,
                next_hops,
            },
        }
    }

    /// Returns the MRT [`CommonHeader`] of this record.
    #[inline]
    pub fn header(&self) -> &CommonHeader {
        &self.header
    }

    /// The number of entries the record declares: the RIB entry count, or the number of NLRI this
    /// update announced and withdrew.
    ///
    /// This is what the header says, not a promise about how many elements the iterator yields: an
    /// entry naming a peer outside the table, or one the record cannot decode, produces fewer.
    /// Never size a buffer from it without a ceiling, since the count comes from the input.
    #[inline]
    pub fn len(&self) -> usize {
        match &self.source {
            RecordSource::Rib { entry_count, .. } => *entry_count as usize,
            RecordSource::Update { entries, .. } => entries.len(),
        }
    }

    /// Returns `true` when the record declares no elements.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns an iterator yielding borrowed [`ElemRef`] views over the record's elements.
    #[inline]
    pub fn iter(&self) -> ElemRefIter<'a> {
        let source = match &self.source {
            RecordSource::Rib {
                entries_bytes,
                peers,
                prefix,
                entry_count,
                flags,
            } => IterSource::Rib {
                data: entries_bytes,
                peers,
                prefix: *prefix,
                remaining: *entry_count,
                flags: *flags,
            },
            RecordSource::Update {
                entries,
                attrs,
                peer_ip,
                peer_asn,
                timestamp,
                next_hops,
            } => IterSource::Update {
                entries,
                attrs,
                peer_ip: *peer_ip,
                peer_asn: *peer_asn,
                timestamp: *timestamp,
                next: 0,
                next_hops: *next_hops,
            },
        };
        ElemRefIter { source }
    }
}

impl<'a> IntoIterator for &RecordElems<'a> {
    type Item = ElemRef<'a>;
    type IntoIter = ElemRefIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// One element of a `BGP4MP` update, as the record declared it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct UpdateEntry {
    prefix: NetworkPrefix,
    elem_type: ElemType,
    flags: u8,
}

/// Iterator over borrowed [`ElemRef`]s within a single [`RecordElems`] record.
pub struct ElemRefIter<'a> {
    source: IterSource<'a>,
}

enum IterSource<'a> {
    Rib {
        data: &'a [u8],
        peers: &'a [Peer],
        prefix: NetworkPrefix,
        remaining: u16,
        flags: u8,
    },
    Update {
        entries: &'a [UpdateEntry],
        attrs: &'a [u8],
        peer_ip: IpAddr,
        peer_asn: Asn,
        timestamp: f64,
        next: usize,
        next_hops: UpdateNextHops,
    },
}

impl<'a> Iterator for ElemRefIter<'a> {
    type Item = ElemRef<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.source {
            IterSource::Rib {
                data,
                peers,
                prefix,
                remaining,
                flags,
            } => loop {
                if *remaining == 0 {
                    return None;
                }
                let with_path_id = (*flags & FLAG_ADD_PATH) != 0;
                let header_len = if with_path_id { 12 } else { 8 };
                if data.len() < header_len {
                    warn!("early break due to error Truncated message: truncated msg while parsing RIB AFI entries");
                    *remaining = 0;
                    return None;
                }
                let peer_index = u16::from_be_bytes([data[0], data[1]]);
                let originated_time = u32::from_be_bytes([data[2], data[3], data[4], data[5]]);
                // With add-path, bytes 6..10 carry this entry's path identifier: two entries of one
                // prefix differ only by it, so the element keeps it.
                // With add-path, bytes 6..10 hold the path id; the element keeps the record's prefix.
                let attr_len =
                    u16::from_be_bytes([data[header_len - 2], data[header_len - 1]]) as usize;
                let end = header_len + attr_len;
                if data.len() < end {
                    warn!(
                        "early break due to error Truncated message: not enough bytes to read. remaining: {}, required: {} while parsing RIB AFI entries",
                        data.len() - header_len,
                        attr_len
                    );
                    *remaining = 0;
                    return None;
                }
                let attrs = &data[header_len..end];
                *data = &data[end..];
                *remaining -= 1;
                // One walk decides both questions: whether the record survives (an unreadable header
                // fails it, as it does on the owned path) and where its attributes end (a value that
                // runs past the block stops the decode there, which is what the owned walker does
                // with the attributes it already read). It runs before the peer lookup: the record's
                // fate cannot depend on whether this entry's peer happens to be in the table.
                let (usable_len, truncated) = match scan_attr_block(attrs) {
                    AttrBlockScan::Usable {
                        usable_len,
                        truncated,
                    } => (
                        usable_len,
                        truncated.map(|(code, declared, available)| {
                            (code, declared as u16, available as u32)
                        }),
                    ),
                    AttrBlockScan::Unreadable => {
                        *remaining = 0;
                        return None;
                    }
                };
                let Some(peer) = peers.get(peer_index as usize) else {
                    // Skip the entry, as the route iterator does, instead of throwing away the
                    // entries behind it.
                    error!("peer ID {} not found in peer_index table", peer_index);
                    continue;
                };
                return Some(ElemRef::new(
                    *prefix,
                    peer,
                    originated_time,
                    *flags,
                    &attrs[..usable_len],
                    truncated,
                ));
            },
            IterSource::Update {
                entries,
                attrs,
                peer_ip,
                peer_asn,
                timestamp,
                next,
                next_hops,
            } => {
                let entry = entries.get(*next)?;
                *next += 1;
                // A withdrawal carries no attributes, exactly as the owned path leaves them unset.
                let attr_bytes: &[u8] = match entry.elem_type {
                    ElemType::ANNOUNCE => attrs,
                    ElemType::WITHDRAW => &[],
                };
                let chosen_next_hop = if (entry.flags & FLAG_MP_NLRI) != 0 {
                    next_hops.mp
                } else {
                    next_hops.classic
                };
                Some(ElemRef::new_update(
                    entry,
                    *peer_ip,
                    *peer_asn,
                    *timestamp,
                    attr_bytes,
                    chosen_next_hop,
                ))
            }
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = match &self.source {
            IterSource::Rib { remaining, .. } => *remaining as usize,
            IterSource::Update { entries, next, .. } => entries.len().saturating_sub(*next),
        };
        (0, Some(remaining))
    }
}

/// Whether a 4-byte-ASN `AS_PATH` / `AS4_PATH` attribute payload is well formed.
///
/// The owned segment parser decides this: a segment type it rejects, or a count that runs past the
/// payload, fails there exactly as it must here.
fn validate_as_path_wire(wire: &[u8]) -> bool {
    crate::parser::bgp::attributes::validate_as_path_slice(wire, &AsnLength::Bits32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bytes_as_be_u32_words_alignment_and_length_check() {
        // Unaligned subslice (offset 1) with valid multiple-of-4 length decodes big-endian u32s.
        let backing = [0xAA, 0x00, 0x00, 0xFD, 0xE8, 0xFF, 0xFF, 0xFF, 0x01];
        let unaligned = &backing[1..9];
        let words = bytes_as_be_u32_words(unaligned);
        assert_eq!(words.len(), 2);
        assert_eq!(words[0].get(), 65_000);
        // NO_EXPORT, written out because the wire value belongs to the attribute module.
        assert_eq!(words[1].get(), 0xFFFF_FF01);

        // Non-multiple-of-4 length is rejected cleanly as empty rather than panicking.
        assert!(bytes_as_be_u32_words(&backing[1..8]).is_empty());
        assert!(bytes_as_be_u32_words(&[]).is_empty());
    }
}

#[cfg(test)]
mod materialise_tests {
    use super::*;

    /// A real TABLE_DUMP_V2 slice: one PEER_INDEX_TABLE followed by 399 RIB records.
    const RIB_FIXTURE: &str = "tests/fixtures/routeviews/bview.slice.gz";

    /// The borrowed view serves updates as well as dumps, and must produce the same elements the
    /// owned record path produces for the same file.
    #[test]
    fn borrowed_update_elems_match_owned_elems() {
        // A 15-minute RIPE update file: BGP4MP messages with 4-byte AS numbers.
        let fixture = "tests/fixtures/ripe/rrc15/2010.02/updates.20100227.1600.gz";
        // The borrowed view serves the AS4 message subtypes; the fixture also carries 2-byte ASN
        // records from 2010, which stay on the owned path and are excluded from the comparison.
        let (owned, legacy_records): (Vec<_>, usize) = {
            let mut elementor = crate::parser::mrt::mrt_elem::Elementor::new();
            let mut owned = Vec::new();
            let mut legacy = 0;
            for record in BgpkitParser::new(fixture)
                .expect("open fixture")
                .into_record_iter()
            {
                if !matches!(record.common_header.entry_subtype, 4 | 5 | 9 | 10) {
                    legacy += 1;
                    continue;
                }
                owned.extend(elementor.record_to_elems(record));
            }
            (owned, legacy)
        };
        assert!(!owned.is_empty(), "fixture produced no elems");
        assert!(
            legacy_records > 0,
            "fixture should exercise the 2-byte skip"
        );

        let mut parser = BgpkitParser::new(fixture).expect("open fixture");
        let mut borrowed = Vec::new();
        while let Some(record) = parser.next_record_elems() {
            assert!(!record.is_empty(), "an update record declared no elements");
            for elem in record.iter() {
                borrowed.push(elem.to_bgp_elem());
            }
        }
        assert_eq!(owned.len(), borrowed.len(), "element count differs");
        for (index, (owned_elem, borrowed_elem)) in owned.iter().zip(&borrowed).enumerate() {
            assert_eq!(owned_elem, borrowed_elem, "element {index} differs");
        }
    }

    /// Every field of a materialised element must equal what the owned record path produces for
    /// the same entry. The reference is the record iterator plus `Elementor`, not `into_elem_iter`,
    /// which now goes through this same borrowed engine.
    #[test]
    fn borrowed_elems_match_owned_elems() {
        let owned: Vec<_> = {
            let mut elementor = crate::parser::mrt::mrt_elem::Elementor::new();
            BgpkitParser::new(RIB_FIXTURE)
                .expect("open fixture")
                .into_record_iter()
                .flat_map(|record| elementor.record_to_elems(record))
                .collect()
        };
        assert!(!owned.is_empty(), "fixture produced no elems");

        let mut parser = BgpkitParser::new(RIB_FIXTURE).expect("open fixture");
        let mut borrowed = Vec::new();
        while let Some(record) = parser.next_record_elems() {
            for elem in record.iter() {
                borrowed.push(elem.to_bgp_elem());
            }
        }

        assert_eq!(owned.len(), borrowed.len(), "element count differs");
        for (index, (owned_elem, borrowed_elem)) in owned.iter().zip(borrowed.iter()).enumerate() {
            assert_eq!(owned_elem, borrowed_elem, "elem {index} differs");
        }
    }
}

#[cfg(test)]
mod wire_parity_tests {
    use crate::models::*;
    use std::io::Cursor;
    use std::str::FromStr;

    /// Wrap a BGP4MP body in an MRT common header.
    fn mrt(subtype: Bgp4MpType, body: Vec<u8>) -> Vec<u8> {
        let mut wire = Vec::new();
        wire.extend_from_slice(&1_600_000_000u32.to_be_bytes());
        wire.extend_from_slice(&(EntryType::BGP4MP as u16).to_be_bytes());
        wire.extend_from_slice(&(subtype as u16).to_be_bytes());
        wire.extend_from_slice(&(body.len() as u32).to_be_bytes());
        wire.extend_from_slice(&body);
        wire
    }

    /// A BGP4MP message body: envelope, then a BGP message of the given type.
    fn bgp4mp_body(asn_len: AsnLength, afi: Afi, msg_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        match asn_len {
            AsnLength::Bits16 => {
                body.extend_from_slice(&64496u16.to_be_bytes());
                body.extend_from_slice(&64497u16.to_be_bytes());
            }
            AsnLength::Bits32 => {
                body.extend_from_slice(&64496u32.to_be_bytes());
                body.extend_from_slice(&64497u32.to_be_bytes());
            }
        }
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&u16::from(afi).to_be_bytes());
        match afi {
            Afi::Ipv4 => {
                body.extend_from_slice(&[192, 0, 2, 1]);
                body.extend_from_slice(&[192, 0, 2, 2]);
            }
            Afi::Ipv6 => {
                body.extend_from_slice(&[
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                ]);
                body.extend_from_slice(&[
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
                ]);
            }
            other => panic!("test does not build BGP4MP records for {other:?}"),
        }
        let mut message = vec![0xFF; 16];
        message.extend_from_slice(&((19 + payload.len()) as u16).to_be_bytes());
        message.push(msg_type);
        message.extend_from_slice(payload);
        body.extend_from_slice(&message);
        body
    }

    /// An UPDATE payload: withdrawn NLRI, attribute block, announced NLRI.
    fn update_payload(withdrawn: &[u8], attributes: &[u8], announced: &[u8]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&(withdrawn.len() as u16).to_be_bytes());
        payload.extend_from_slice(withdrawn);
        payload.extend_from_slice(&(attributes.len() as u16).to_be_bytes());
        payload.extend_from_slice(attributes);
        payload.extend_from_slice(announced);
        payload
    }

    /// One path attribute with a one-octet length. Optional attributes need the optional bit, or
    /// the parser treats the flag byte as a validation finding and drops the attribute.
    fn attr(code: u8, body: &[u8]) -> Vec<u8> {
        let optional = matches!(code, 4 | 7 | 14 | 15 | 16 | 17 | 18 | 35);
        let flags = if optional { 0x80 } else { 0x40 };
        let mut out = vec![flags, code, body.len() as u8];
        out.extend_from_slice(body);
        out
    }

    fn origin_igp() -> Vec<u8> {
        attr(1, &[0])
    }

    fn next_hop() -> Vec<u8> {
        attr(3, &[192, 0, 2, 254])
    }

    /// AS_SEQUENCE of length zero followed by a real one: the owned renderer writes a separator for
    /// the empty segment, so a view that skipped it would compare positions differently.
    fn as_path_with_empty_segment() -> Vec<u8> {
        let mut body = vec![2u8, 0];
        body.extend_from_slice(&[2u8, 2]);
        body.extend_from_slice(&3356u32.to_be_bytes());
        body.extend_from_slice(&174u32.to_be_bytes());
        attr(2, &body)
    }

    fn as_path(asns: &[u32], width: AsnLength) -> Vec<u8> {
        let mut body = vec![2u8, asns.len() as u8];
        for asn in asns {
            match width {
                AsnLength::Bits16 => body.extend_from_slice(&(*asn as u16).to_be_bytes()),
                AsnLength::Bits32 => body.extend_from_slice(&asn.to_be_bytes()),
            }
        }
        attr(2, &body)
    }

    /// MP_UNREACH_NLRI for AFI 1, SAFI 4 (labelled unicast): one NLRI whose first 24 of 48 bits are
    /// the compatibility field, leaving 203.0.113.0/24.
    fn labelled_withdrawal_attr() -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&1u16.to_be_bytes());
        body.push(4);
        body.push(48);
        body.extend_from_slice(&[0x00, 0x01, 0x02]);
        body.extend_from_slice(&[203, 0, 113]);
        attr(15, &body)
    }

    /// A one-octet NLRI encoding of an IPv4 prefix.
    fn nlri(prefix: &str) -> Vec<u8> {
        let network = NetworkPrefix::from_str(prefix).expect("parse prefix");
        let bits = network.prefix.prefix_len();
        let mut out = vec![bits];
        match network.prefix {
            ipnet::IpNet::V4(v4) => {
                let octets = v4.addr().octets();
                out.extend_from_slice(&octets[..usize::from(bits).div_ceil(8)]);
            }
            ipnet::IpNet::V6(_) => panic!("test builds IPv4 NLRI here"),
        }
        out
    }

    fn owned_elems(wire: &[u8]) -> Vec<BgpElem> {
        crate::BgpkitParser::from_reader(Cursor::new(wire.to_vec()))
            .into_elem_iter()
            .collect()
    }

    fn borrowed_elems(wire: &[u8]) -> Vec<BgpElem> {
        let mut parser = crate::BgpkitParser::from_reader(Cursor::new(wire.to_vec()));
        let mut elems = Vec::new();
        while let Some(record) = parser.next_record_elems() {
            for elem in &record {
                elems.push(elem.to_bgp_elem());
            }
        }
        elems
    }

    /// Wrap a body in an MRT header of an explicit entry type and subtype.
    fn mrt_typed(entry: EntryType, subtype: u16, body: Vec<u8>) -> Vec<u8> {
        let mut wire = Vec::new();
        wire.extend_from_slice(&1_600_000_000u32.to_be_bytes());
        wire.extend_from_slice(&(entry as u16).to_be_bytes());
        wire.extend_from_slice(&subtype.to_be_bytes());
        wire.extend_from_slice(&(body.len() as u32).to_be_bytes());
        wire.extend_from_slice(&body);
        wire
    }

    /// A `PEER_INDEX_TABLE` record with one peer, then one `RIB_AFI` record for the prefix, mirroring
    /// what a dump carries.
    fn rib_record(
        rib_subtype: u16,
        prefix_len: u8,
        prefix_bytes: &[u8],
        attributes: &[u8],
    ) -> Vec<u8> {
        let mut peer_table = Vec::new();
        peer_table.extend_from_slice(&[192, 0, 2, 10]); // collector BGP id
        peer_table.extend_from_slice(&0u16.to_be_bytes()); // empty view name
        peer_table.extend_from_slice(&1u16.to_be_bytes()); // one peer
        peer_table.push(0); // peer type
        peer_table.extend_from_slice(&[192, 0, 2, 20]); // peer BGP id
        peer_table.extend_from_slice(&[192, 0, 2, 30]); // peer address
        peer_table.extend_from_slice(&64496u32.to_be_bytes()); // peer ASN
        let mut wire = mrt_typed(
            EntryType::TABLE_DUMP_V2,
            TableDumpV2Type::PeerIndexTable as u16,
            peer_table,
        );

        let mut body = Vec::new();
        body.extend_from_slice(&1u32.to_be_bytes()); // sequence number
        body.push(prefix_len);
        body.extend_from_slice(prefix_bytes);
        body.extend_from_slice(&1u16.to_be_bytes()); // one entry
        body.extend_from_slice(&0u16.to_be_bytes()); // peer index
        body.extend_from_slice(&1_600_000_000u32.to_be_bytes()); // originated time
        body.extend_from_slice(&(attributes.len() as u16).to_be_bytes());
        body.extend_from_slice(attributes);
        wire.extend_from_slice(&mrt_typed(EntryType::TABLE_DUMP_V2, rib_subtype, body));
        wire
    }

    /// Both paths must produce the same elements for a shape that is legal but rare in real traffic.
    fn assert_same(wire: &[u8]) -> Vec<BgpElem> {
        let owned = owned_elems(wire);
        let borrowed = borrowed_elems(wire);
        assert_eq!(owned, borrowed, "owned and borrowed elements differ");
        owned
    }

    #[test]
    fn empty_as_path_segment() {
        // RFC 4271 §4.3: the path segment value field contains one or more AS
        // numbers, so a zero-length segment is malformed and the AS_PATH is
        // discarded. Both walks must agree on the result.
        let attributes: Vec<u8> = [origin_igp(), as_path_with_empty_segment(), next_hop()].concat();
        let wire = mrt(
            Bgp4MpType::MessageAs4,
            bgp4mp_body(
                AsnLength::Bits32,
                Afi::Ipv4,
                2,
                &update_payload(&[], &attributes, &nlri("198.51.100.0/24")),
            ),
        );
        let elems = assert_same(&wire);
        assert_eq!(elems.len(), 1);
        let rendered = elems[0].as_path.as_ref().map(|path| path.to_string());
        assert!(
            rendered.is_none(),
            "malformed AS_PATH must be discarded, got {rendered:?}"
        );
    }

    /// RFC 4271 §4.3: a prefix in both WITHDRAWN ROUTES and NLRI counts as not withdrawn, and the
    /// borrowed walk has to agree with the owned path about it.
    #[test]
    fn reannounced_prefix_is_not_withdrawn() {
        let attributes: Vec<u8> = [
            origin_igp(),
            as_path(&[3356, 174], AsnLength::Bits32),
            next_hop(),
        ]
        .concat();
        let withdrawn = [nlri("198.51.100.0/24"), nlri("203.0.113.0/24")].concat();
        let wire = mrt(
            Bgp4MpType::MessageAs4,
            bgp4mp_body(
                AsnLength::Bits32,
                Afi::Ipv4,
                2,
                &update_payload(&withdrawn, &attributes, &nlri("198.51.100.0/24")),
            ),
        );
        let elems = assert_same(&wire);
        let summary: Vec<(ElemType, String)> = elems
            .iter()
            .map(|e| (e.elem_type, e.prefix.to_string()))
            .collect();
        assert_eq!(
            summary,
            vec![
                (ElemType::ANNOUNCE, "198.51.100.0/24".to_string()),
                (ElemType::WITHDRAW, "203.0.113.0/24".to_string())
            ]
        );
    }

    #[test]
    fn labelled_withdrawal() {
        let attributes: Vec<u8> = [
            origin_igp(),
            as_path(&[3356, 174], AsnLength::Bits32),
            labelled_withdrawal_attr(),
        ]
        .concat();
        let wire = mrt(
            Bgp4MpType::MessageAs4,
            bgp4mp_body(
                AsnLength::Bits32,
                Afi::Ipv4,
                2,
                &update_payload(&[], &attributes, &[]),
            ),
        );
        let elems = assert_same(&wire);
        assert_eq!(elems.len(), 1);
        assert_eq!(elems[0].prefix.prefix.to_string(), "203.0.113.0/24");
        assert_eq!(elems[0].elem_type, ElemType::WITHDRAW);
    }

    /// A `PEER_INDEX_TABLE` record with exactly one peer, for tests that need a table of their own.
    fn peer_index_table_one_peer() -> Vec<u8> {
        let mut peer_table = Vec::new();
        peer_table.extend_from_slice(&[192, 0, 2, 10]); // collector BGP id
        peer_table.extend_from_slice(&0u16.to_be_bytes()); // empty view name
        peer_table.extend_from_slice(&1u16.to_be_bytes()); // one peer
        peer_table.push(0); // peer type
        peer_table.extend_from_slice(&[192, 0, 2, 20]); // peer BGP id
        peer_table.extend_from_slice(&[192, 0, 2, 30]); // peer address
        peer_table.extend_from_slice(&64496u32.to_be_bytes()); // peer ASN
        mrt_typed(
            EntryType::TABLE_DUMP_V2,
            TableDumpV2Type::PeerIndexTable as u16,
            peer_table,
        )
    }

    /// One RIB record with two entries for one prefix, the first naming a peer the table does not
    /// have. Every element path must skip that entry and still serve the one behind it, the way
    /// the route iterator already does; stopping at the bad entry drops a servable route.
    #[test]
    fn unknown_peer_index() {
        let attributes: Vec<u8> = [
            origin_igp(),
            as_path(&[64496, 3356], AsnLength::Bits32),
            next_hop(),
        ]
        .concat();

        let mut wire = peer_index_table_one_peer();
        let mut body = Vec::new();
        body.extend_from_slice(&1u32.to_be_bytes()); // sequence number
        body.push(24);
        body.extend_from_slice(&[203, 0, 113]);
        body.extend_from_slice(&2u16.to_be_bytes()); // two entries
        for peer_index in [9u16, 0u16] {
            body.extend_from_slice(&peer_index.to_be_bytes());
            body.extend_from_slice(&1_600_000_000u32.to_be_bytes());
            body.extend_from_slice(&(attributes.len() as u16).to_be_bytes());
            body.extend_from_slice(&attributes);
        }
        wire.extend_from_slice(&mrt_typed(
            EntryType::TABLE_DUMP_V2,
            TableDumpV2Type::RibIpv4Unicast as u16,
            body,
        ));

        let elems = borrowed_elems(&wire);
        assert_eq!(elems.len(), 1, "only the entry with a known peer survives");
        assert_eq!(elems[0].peer_ip.to_string(), "192.0.2.30");

        let routes: Vec<_> = crate::BgpkitParser::from_reader(Cursor::new(wire.clone()))
            .into_route_iter()
            .collect();
        assert_eq!(routes.len(), elems.len(), "route and element paths differ");
        assert_eq!(routes[0].peer_ip.to_string(), "192.0.2.30");

        // The owned record path must agree too, or `bgp -m elems` depends on which iterator a
        // caller happens to pick.
        let mut elementor = crate::parser::mrt::mrt_elem::Elementor::new();
        let owned: Vec<_> = crate::BgpkitParser::from_reader(Cursor::new(wire))
            .into_record_iter()
            .flat_map(|record| elementor.record_to_elems(record))
            .collect();
        assert_eq!(
            owned.len(),
            elems.len(),
            "owned and borrowed element paths differ"
        );
        assert_eq!(owned[0].peer_ip.to_string(), "192.0.2.30");
    }

    /// An attribute block that cannot be read at all ends the record whether or not that entry's
    /// peer is in the table. The borrowed path used to skip on the peer first, so it served the
    /// entries behind a block the owned and route paths drop.
    #[test]
    fn unreadable_block_on_unknown_peer_entry() {
        let attributes: Vec<u8> = [
            origin_igp(),
            as_path(&[64496, 3356], AsnLength::Bits32),
            next_hop(),
        ]
        .concat();

        let mut wire = peer_index_table_one_peer();
        let mut body = Vec::new();
        body.extend_from_slice(&1u32.to_be_bytes()); // sequence number
        body.push(24);
        body.extend_from_slice(&[203, 0, 113]);
        body.extend_from_slice(&2u16.to_be_bytes()); // two entries
        body.extend_from_slice(&9u16.to_be_bytes()); // unknown peer
        body.extend_from_slice(&1_600_000_000u32.to_be_bytes());
        body.extend_from_slice(&3u16.to_be_bytes());
        // Extended-length flag with only one length octet: the header cannot be read at all.
        body.extend_from_slice(&[0x10, 0x01, 0x00]);
        body.extend_from_slice(&0u16.to_be_bytes()); // the peer the table has
        body.extend_from_slice(&1_600_000_000u32.to_be_bytes());
        body.extend_from_slice(&(attributes.len() as u16).to_be_bytes());
        body.extend_from_slice(&attributes);
        wire.extend_from_slice(&mrt_typed(
            EntryType::TABLE_DUMP_V2,
            TableDumpV2Type::RibIpv4Unicast as u16,
            body,
        ));

        assert!(
            borrowed_elems(&wire).is_empty(),
            "the borrowed path drops the record"
        );
        let routes: Vec<_> = crate::BgpkitParser::from_reader(Cursor::new(wire.clone()))
            .into_route_iter()
            .collect();
        assert!(routes.is_empty(), "the route path drops the record");
        let mut elementor = crate::parser::mrt::mrt_elem::Elementor::new();
        let owned: Vec<_> = crate::BgpkitParser::from_reader(Cursor::new(wire))
            .into_record_iter()
            .flat_map(|record| elementor.record_to_elems(record))
            .collect();
        assert!(owned.is_empty(), "the owned path drops the record");
    }

    #[test]
    fn borrowed_walk_reports_a_bad_bgp_marker() {
        let attributes = [origin_igp(), next_hop()].concat();
        let payload = update_payload(&[], &attributes, &[24, 203, 0, 113]);
        let mut body = bgp4mp_body(AsnLength::Bits32, Afi::Ipv4, 2, &payload);
        // The BGP message starts after the BGP4MP envelope: 4 + 4 + 2 + 2 + 4 + 4.
        body[20] = 0x00;
        let mut out = Vec::new();
        let filled =
            super::update::fill_update_entries(&body, Bgp4MpType::MessageAs4 as u16, &mut out)
                .expect("the walk accepts the rest of the message");
        assert!(filled.bad_marker);

        let body = bgp4mp_body(AsnLength::Bits32, Afi::Ipv4, 2, &payload);
        let mut out = Vec::new();
        let filled =
            super::update::fill_update_entries(&body, Bgp4MpType::MessageAs4 as u16, &mut out)
                .expect("a valid marker is accepted");
        assert!(!filled.bad_marker);
    }

    /// `count_elems` consumes the records, so a second call used to return only the accumulated
    /// `unserved_elems`. It must answer the same number both times.
    #[test]
    fn count_elems_idempotent() {
        let attributes: Vec<u8> = [
            origin_igp(),
            as_path(&[64496, 3356], AsnLength::Bits32),
            next_hop(),
        ]
        .concat();
        let wire = rib_record(
            TableDumpV2Type::RibIpv4Unicast as u16,
            24,
            &[203, 0, 113],
            &attributes,
        );
        let mut parser = crate::BgpkitParser::from_reader(Cursor::new(wire));
        let first = parser.count_elems();
        assert_eq!(first, Some(1));
        assert_eq!(
            parser.count_elems(),
            first,
            "a second count must not add the unserved elements again"
        );

        // A parser that already yielded a record can only report the remainder, so it refuses to
        // answer instead of returning a smaller number that looks authoritative.
        let attributes: Vec<u8> = [origin_igp(), next_hop()].concat();
        let wire = rib_record(
            TableDumpV2Type::RibIpv4Unicast as u16,
            24,
            &[203, 0, 113],
            &attributes,
        );
        let mut parser = crate::BgpkitParser::from_reader(Cursor::new(wire));
        assert!(
            parser.next_record_elems().is_some(),
            "one record to consume"
        );
        assert_eq!(
            parser.count_elems(),
            None,
            "a partially read parser has no total to report"
        );

        // Direct record consumption advances the parser too. Without this, `count_elems` would
        // return the number of records left, which is not the total its caller asked for.
        let attributes: Vec<u8> = [origin_igp(), next_hop()].concat();
        let wire = rib_record(
            TableDumpV2Type::RibIpv4Unicast as u16,
            24,
            &[203, 0, 113],
            &attributes,
        );
        let mut parser = crate::BgpkitParser::from_reader(Cursor::new(wire));
        assert!(parser.next_record().is_ok(), "one record to consume");
        assert_eq!(parser.count_elems(), None);
    }

    /// A dump's `NEXT_HOP` is encoded with the record's family, so an IPv6 entry carries sixteen
    /// bytes. Reading it as IPv4 would report the first four octets as the next hop.
    #[test]
    fn ipv6_dump_entry_reads_a_sixteen_byte_next_hop() {
        let next_hop = [0x20u8, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let attributes: Vec<u8> = [
            origin_igp(),
            as_path(&[3356, 174], AsnLength::Bits32),
            attr(3, &next_hop),
        ]
        .concat();
        // RIB_IPV6_UNICAST, 2001:db8::/32
        let wire = rib_record(4, 32, &[0x20, 0x01, 0x0d, 0xb8], &attributes);
        let elems = assert_same(&wire);
        assert_eq!(elems.len(), 1);
        assert_eq!(elems[0].next_hop, Some("2001:db8::1".parse().unwrap()));
    }

    /// The prefix accessor must carry the ADD-PATH identifier the record declared.
    #[test]
    fn add_path_identifier_survives_the_prefix_accessor() {
        let attributes: Vec<u8> = [
            origin_igp(),
            as_path(&[3356, 174], AsnLength::Bits32),
            next_hop(),
        ]
        .concat();
        let mut announced = 7u32.to_be_bytes().to_vec();
        announced.extend_from_slice(&nlri("203.0.113.0/24"));
        let wire = mrt(
            Bgp4MpType::MessageAs4Addpath,
            bgp4mp_body(
                AsnLength::Bits32,
                Afi::Ipv4,
                2,
                &update_payload(&[], &attributes, &announced),
            ),
        );
        let elems = assert_same(&wire);
        assert_eq!(elems.len(), 1);
        assert_eq!(elems[0].prefix.path_id, Some(7));

        let mut parser = crate::BgpkitParser::from_reader(Cursor::new(wire));
        let mut seen = 0;
        while let Some(record) = parser.next_record_elems() {
            for elem in &record {
                assert_eq!(elem.prefix().path_id, Some(7));
                seen += 1;
            }
        }
        assert_eq!(seen, 1);
    }

    /// A 2-byte-ASN BGP4MP record is outside the borrowed view's scope: it produces no elements
    /// there while the owned path parses it. This pins the documented boundary.
    #[test]
    fn two_byte_asn_record_is_not_served_by_the_view() {
        let attributes: Vec<u8> = [
            origin_igp(),
            as_path(&[3356, 174], AsnLength::Bits16),
            next_hop(),
        ]
        .concat();
        let wire = mrt(
            Bgp4MpType::Message,
            bgp4mp_body(
                AsnLength::Bits16,
                Afi::Ipv4,
                2,
                &update_payload(&[], &attributes, &nlri("198.51.100.0/24")),
            ),
        );
        assert_eq!(owned_elems(&wire).len(), 1);
        assert!(borrowed_elems(&wire).is_empty());
    }

    /// RFC 4760 §3: a record whose reachability is carried in MP_REACH_NLRI ignores a NEXT_HOP
    /// attribute carried alongside it, so the element keeps the IPv6 next hop from MP_REACH.
    #[test]
    fn ipv6_announcement_ignores_next_hop_attribute_with_mp_reach() {
        let mut mp_reach = Vec::new();
        mp_reach.extend_from_slice(&2u16.to_be_bytes());
        mp_reach.push(1);
        mp_reach.push(16);
        mp_reach.extend_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfe,
        ]);
        mp_reach.push(0);
        mp_reach.push(32);
        mp_reach.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        let attributes: Vec<u8> = [
            origin_igp(),
            as_path(&[3356, 174], AsnLength::Bits32),
            next_hop(),
            attr(14, &mp_reach),
        ]
        .concat();
        let wire = mrt(
            Bgp4MpType::MessageAs4,
            bgp4mp_body(
                AsnLength::Bits32,
                Afi::Ipv4,
                2,
                &update_payload(&[], &attributes, &[]),
            ),
        );
        let elems = assert_same(&wire);
        assert_eq!(elems.len(), 1);
        assert_eq!(elems[0].next_hop, Some("2001:db8::fe".parse().unwrap()));
    }

    /// An UPDATE can carry classic IPv4 NLRI and MP_REACH_NLRI together. Each prefix keeps the
    /// next hop of the field it arrived in: NEXT_HOP for the classic NLRI, MP_REACH for the
    /// MP_REACH prefixes (RFC 4760 §3).
    #[test]
    fn mixed_update_keeps_next_hop_per_nlri_source() {
        let mut mp_reach = Vec::new();
        mp_reach.extend_from_slice(&2u16.to_be_bytes());
        mp_reach.push(1);
        mp_reach.push(16);
        mp_reach.extend_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfe,
        ]);
        mp_reach.push(0);
        mp_reach.push(32);
        mp_reach.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        let attributes: Vec<u8> = [
            origin_igp(),
            as_path(&[3356, 174], AsnLength::Bits32),
            next_hop(),
            attr(14, &mp_reach),
        ]
        .concat();
        let wire = mrt(
            Bgp4MpType::MessageAs4,
            bgp4mp_body(
                AsnLength::Bits32,
                Afi::Ipv4,
                2,
                &update_payload(&[], &attributes, &nlri("198.51.100.0/24")),
            ),
        );
        let elems = assert_same(&wire);
        assert_eq!(owned_record_elems(&wire), elems);
        assert_eq!(elems.len(), 2);
        assert_eq!(elems[0].prefix.prefix.to_string(), "198.51.100.0/24");
        assert_eq!(elems[0].next_hop, Some("192.0.2.254".parse().unwrap()));
        assert_eq!(elems[1].prefix.prefix.to_string(), "2001:db8::/32");
        assert_eq!(elems[1].next_hop, Some("2001:db8::fe".parse().unwrap()));

        // The borrowed accessor must agree with the materialised element per source.
        let expected = ["192.0.2.254", "2001:db8::fe"];
        let mut parser = crate::BgpkitParser::from_reader(Cursor::new(wire));
        let mut seen = 0;
        while let Some(record) = parser.next_record_elems() {
            for elem in &record {
                assert_eq!(elem.next_hop(), Some(expected[seen].parse().unwrap()));
                seen += 1;
            }
        }
        assert_eq!(seen, 2);
    }

    /// The cross-source fallbacks when one next-hop source is absent, and a withdrawal carrying a
    /// non-None record next hop: the borrowed accessor must still report None.
    #[test]
    fn update_next_hop_cross_source_fallbacks_and_withdrawal() {
        // MP_REACH with a zero-length next hop falls back to NEXT_HOP; the same record's
        // withdrawal reports no next hop.
        let mut mp_reach = Vec::new();
        mp_reach.extend_from_slice(&2u16.to_be_bytes());
        mp_reach.push(1);
        mp_reach.push(0); // empty next hop
        mp_reach.push(0); // reserved
        mp_reach.push(32);
        mp_reach.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        let attributes: Vec<u8> = [
            origin_igp(),
            as_path(&[3356, 174], AsnLength::Bits32),
            next_hop(),
            attr(14, &mp_reach),
        ]
        .concat();
        let wire = mrt(
            Bgp4MpType::MessageAs4,
            bgp4mp_body(
                AsnLength::Bits32,
                Afi::Ipv4,
                2,
                &update_payload(&nlri("203.0.113.0/24"), &attributes, &[]),
            ),
        );
        let elems = assert_same(&wire);
        assert_eq!(elems.len(), 2);
        assert_eq!(elems[0].prefix.prefix.to_string(), "2001:db8::/32");
        assert_eq!(elems[0].next_hop, Some("192.0.2.254".parse().unwrap()));
        assert_eq!(elems[1].elem_type, ElemType::WITHDRAW);
        assert_eq!(elems[1].next_hop, None);

        let mut parser = crate::BgpkitParser::from_reader(Cursor::new(wire));
        let mut seen = 0;
        while let Some(record) = parser.next_record_elems() {
            for elem in &record {
                let materialised = elem.to_bgp_elem();
                assert_eq!(elem.next_hop(), materialised.next_hop);
                if materialised.elem_type == ElemType::WITHDRAW {
                    assert_eq!(elem.next_hop(), None);
                }
                seen += 1;
            }
        }
        assert_eq!(seen, 2);

        // A classic IPv4 NLRI with no NEXT_HOP attribute falls back to the MP_REACH next hop.
        let mut mp_reach = Vec::new();
        mp_reach.extend_from_slice(&2u16.to_be_bytes());
        mp_reach.push(1);
        mp_reach.push(16);
        mp_reach.extend_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfe,
        ]);
        mp_reach.push(0);
        mp_reach.push(32);
        mp_reach.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        let attributes: Vec<u8> = [
            origin_igp(),
            as_path(&[3356, 174], AsnLength::Bits32),
            attr(14, &mp_reach),
        ]
        .concat();
        let wire = mrt(
            Bgp4MpType::MessageAs4,
            bgp4mp_body(
                AsnLength::Bits32,
                Afi::Ipv4,
                2,
                &update_payload(&[], &attributes, &nlri("198.51.100.0/24")),
            ),
        );
        let elems = assert_same(&wire);
        assert_eq!(elems.len(), 2);
        assert_eq!(elems[0].prefix.prefix.to_string(), "198.51.100.0/24");
        assert_eq!(elems[0].next_hop, Some("2001:db8::fe".parse().unwrap()));
        assert_eq!(elems[1].prefix.prefix.to_string(), "2001:db8::/32");
        assert_eq!(elems[1].next_hop, Some("2001:db8::fe".parse().unwrap()));
    }

    /// A RIB entry carrying both a NEXT_HOP attribute and MP_REACH_NLRI keeps the MP_REACH next
    /// hop (RFC 4760 §3), through both the materialised element and the borrowed accessor.
    #[test]
    fn ipv6_dump_entry_prefers_mp_reach_next_hop() {
        let mut mp_reach = Vec::new();
        mp_reach.extend_from_slice(&2u16.to_be_bytes());
        mp_reach.push(1);
        mp_reach.push(16);
        mp_reach.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        mp_reach.push(0);
        mp_reach.push(32);
        mp_reach.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        let attribute_next_hop = [0x20u8, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let attributes: Vec<u8> = [
            origin_igp(),
            as_path(&[3356, 174], AsnLength::Bits32),
            attr(3, &attribute_next_hop),
            attr(14, &mp_reach),
        ]
        .concat();
        // RIB_IPV6_UNICAST, 2001:db8::/32
        let wire = rib_record(4, 32, &[0x20, 0x01, 0x0d, 0xb8], &attributes);
        let elems = assert_same(&wire);
        assert_eq!(owned_record_elems(&wire), elems);
        assert_eq!(elems.len(), 1);
        assert_eq!(elems[0].next_hop, Some("2001:db8::2".parse().unwrap()));

        let mut parser = crate::BgpkitParser::from_reader(Cursor::new(wire));
        let mut seen = 0;
        while let Some(record) = parser.next_record_elems() {
            for elem in &record {
                assert_eq!(elem.next_hop(), Some("2001:db8::2".parse().unwrap()));
                seen += 1;
            }
        }
        assert_eq!(seen, 1);
    }

    /// A one-segment `AS_SEQUENCE` of 4-octet AS numbers, as the given attribute type: 2 for
    /// AS_PATH and 17 for AS4_PATH.
    fn as_path_typed(code: u8, asns: &[u32]) -> Vec<u8> {
        let mut body = vec![2u8, asns.len() as u8];
        for asn in asns {
            body.extend_from_slice(&asn.to_be_bytes());
        }
        attr(code, &body)
    }

    /// An `MP_REACH_NLRI` for AFI 1 / SAFI 1: a 4-octet next hop and one /24 prefix.
    fn mp_reach(next_hop: [u8; 4], prefix: [u8; 3]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&1u16.to_be_bytes());
        body.push(1); // SAFI unicast
        body.push(4); // next-hop length
        body.extend_from_slice(&next_hop);
        body.push(0); // reserved
        body.push(24);
        body.extend_from_slice(&prefix);
        attr(14, &body)
    }

    /// The AGGREGATOR / AS4_AGGREGATOR pair a 4-octet session sends for an aggregating AS that does
    /// not fit: the AS_TRANS placeholder in type 7 and the real value in type 18.
    fn aggregator_attrs(as4_first: bool) -> Vec<u8> {
        let mut aggregator_body = 23456u16.to_be_bytes().to_vec();
        aggregator_body.extend_from_slice(&[192, 0, 2, 1]);
        let aggregator = attr(7, &aggregator_body);
        let mut as4_body = 65010u32.to_be_bytes().to_vec();
        as4_body.extend_from_slice(&[192, 0, 2, 2]);
        let as4_aggregator = attr(18, &as4_body);
        match as4_first {
            true => [as4_aggregator, aggregator].concat(),
            false => [aggregator, as4_aggregator].concat(),
        }
    }

    /// One `BGP4MP_AS4` update in which every attribute the element path reads appears twice, so the
    /// two paths have to agree on which copy is the value. The aggregator pair is emitted in both
    /// orders: its answer depends on the attribute type, never on the order.
    fn duplicate_update_record(as4_aggregator_first: bool) -> Vec<u8> {
        let attributes: Vec<u8> = [
            origin_igp(),
            attr(1, &[1]),
            attr(4, &100u32.to_be_bytes()),
            attr(4, &200u32.to_be_bytes()),
            attr(5, &300u32.to_be_bytes()),
            attr(5, &400u32.to_be_bytes()),
            as_path_typed(2, &[3356, 174]),
            as_path_typed(2, &[64500]),
            as_path_typed(17, &[400644]),
            as_path_typed(17, &[64510]),
            attr(3, &[192, 0, 2, 254]),
            attr(3, &[192, 0, 2, 253]),
            attr(35, &65001u32.to_be_bytes()),
            attr(35, &65002u32.to_be_bytes()),
            mp_reach([192, 0, 2, 200], [203, 0, 113]),
            mp_reach([192, 0, 2, 201], [198, 51, 100]),
            aggregator_attrs(as4_aggregator_first),
        ]
        .concat();
        mrt(
            Bgp4MpType::MessageAs4,
            bgp4mp_body(
                AsnLength::Bits32,
                Afi::Ipv4,
                2,
                &update_payload(&[], &attributes, &[]),
            ),
        )
    }

    /// The record-level attribute prefilter reads the same attribute block as the element path,
    /// so it must resolve a duplicate ORIGIN the same way. Last-wins here dropped records whose
    /// elements matched the filter, which is silent data loss rather than a slower query.
    #[test]
    fn duplicate_origin_filter_matches_the_element_origin() {
        let wire = duplicate_update_record(false);
        let elems: Vec<_> = crate::BgpkitParser::from_reader(Cursor::new(wire.clone()))
            .into_elem_iter()
            .collect();
        assert_eq!(elems.len(), 1);
        assert_eq!(elems[0].origin, Some(crate::models::Origin::IGP));

        let filtered = crate::BgpkitParser::from_reader(Cursor::new(wire.clone()))
            .add_filter("origin", "igp")
            .expect("origin filter")
            .into_elem_iter()
            .count();
        assert_eq!(
            filtered, 1,
            "the record prefilter dropped an element the filter matches"
        );

        let other = crate::BgpkitParser::from_reader(Cursor::new(wire))
            .add_filter("origin", "egp")
            .expect("origin filter")
            .into_elem_iter()
            .count();
        assert_eq!(other, 0, "the second ORIGIN must not decide the filter");
    }

    /// The record-level prefilter keeps the first decodable AS_PATH, like the element path and
    /// `get_relevant_attributes`. A last-wins read decides the filter from the second path and skips
    /// a record whose element matched, which is silent data loss rather than a slower query.
    #[test]
    fn duplicate_as_path_filter_matches_the_element_origin() {
        let attributes: Vec<u8> = [
            origin_igp(),
            as_path_typed(2, &[64500, 64496]),
            as_path_typed(2, &[64511]),
            mp_reach([192, 0, 2, 200], [203, 0, 113]),
        ]
        .concat();
        let wire = mrt(
            Bgp4MpType::MessageAs4,
            bgp4mp_body(
                AsnLength::Bits32,
                Afi::Ipv4,
                2,
                &update_payload(&[], &attributes, &[]),
            ),
        );

        let unfiltered = crate::BgpkitParser::from_reader(Cursor::new(wire.clone()))
            .into_elem_iter()
            .count();
        assert_eq!(unfiltered, 1);

        let filtered = crate::BgpkitParser::from_reader(Cursor::new(wire))
            .add_filter("origin_asn", "64496")
            .expect("origin_asn filter")
            .into_elem_iter()
            .count();
        assert_eq!(
            filtered, unfiltered,
            "the record prefilter must read the AS_PATH the element reports"
        );
    }

    /// `BgpRouteElem` is built by a different attribute walk than the elements, so a duplicate
    /// AS_PATH or MP_REACH_NLRI must resolve the same way in both or the two iterators describe
    /// different routes for one record.
    #[test]
    fn duplicate_attributes_match_the_route_iterator() {
        let wire = duplicate_update_record(true);
        let elem = crate::BgpkitParser::from_reader(Cursor::new(wire.clone()))
            .into_elem_iter()
            .next()
            .expect("element");
        let route = crate::BgpkitParser::from_reader(Cursor::new(wire))
            .into_route_iter()
            .next()
            .expect("route");

        assert_eq!(route.prefix, elem.prefix);
        assert_eq!(route.as_path.as_deref(), elem.as_path.as_ref());
    }

    /// The owned element path: the record iterator plus `Elementor`. `into_elem_iter` materialises
    /// RIB records from this borrowed view, so it cannot be the reference for a dump record.
    fn owned_record_elems(wire: &[u8]) -> Vec<BgpElem> {
        let mut elementor = crate::parser::mrt::mrt_elem::Elementor::new();
        crate::BgpkitParser::from_reader(Cursor::new(wire.to_vec()))
            .into_record_iter()
            .flat_map(|record| elementor.record_to_elems(record))
            .collect()
    }

    /// Duplicate attributes must resolve the same way on both paths, and the copy they resolve to is
    /// the first one. The record is sent with the aggregator pair in both orders, so a last-wins or
    /// order-dependent reader cannot pass by coincidence.
    #[test]
    fn duplicate_attributes_keep_the_first_on_both_paths() {
        let wire = [
            duplicate_update_record(false),
            duplicate_update_record(true),
        ]
        .concat();
        let owned = owned_record_elems(&wire);
        let borrowed = borrowed_elems(&wire);
        assert_eq!(owned.len(), 2, "one element per record");
        assert_eq!(owned, borrowed, "owned and borrowed elements differ");

        for elem in &owned {
            assert_eq!(elem.origin, Some(Origin::IGP));
            assert_eq!(elem.med, Some(100));
            assert_eq!(elem.local_pref, Some(300));
            // The announcement comes from MP_REACH_NLRI, so its next hop wins over NEXT_HOP.
            assert_eq!(elem.next_hop, Some("192.0.2.200".parse().unwrap()));
            assert_eq!(elem.only_to_customer, Some(Asn::from(65001u32)));
            // The first AS_PATH, merged with the first AS4_PATH (RFC 6793 §4.2.3).
            assert_eq!(
                elem.as_path.as_ref().map(|path| path.to_string()),
                Some("3356 400644".to_string())
            );
            // 203.0.113.0/24 comes from the first MP_REACH_NLRI; the second announced
            // 198.51.100.0/24 and must not appear.
            assert_eq!(elem.prefix.prefix.to_string(), "203.0.113.0/24");
            // AS_TRANS in AGGREGATOR is replaced by the AS4_AGGREGATOR value in either order.
            assert_eq!(elem.aggr_asn, Some(Asn::from(65010u32)));
            assert_eq!(elem.aggr_ip, Some("192.0.2.2".parse().unwrap()));
        }

        // The borrowed accessors must answer with the same copy the materialised element carries.
        let mut parser = crate::BgpkitParser::from_reader(Cursor::new(wire));
        let mut seen = 0;
        while let Some(record) = parser.next_record_elems() {
            for elem in &record {
                let materialised = elem.to_bgp_elem();
                assert_eq!(elem.med(), materialised.med);
                assert_eq!(elem.local_pref(), materialised.local_pref);
                assert_eq!(elem.next_hop(), materialised.next_hop);
                assert_eq!(elem.as_path().to_as_path(), materialised.as_path);
                assert_eq!(
                    elem.origin_asns().to_vec(),
                    materialised.origin_asns.clone().unwrap()
                );
                seen += 1;
            }
        }
        assert_eq!(seen, 2);
    }

    /// A dump entry's next hop is read by two passes, the `next_hop` accessor and `to_bgp_elem`.
    /// Duplicate `MP_REACH_NLRI` attributes must leave both with the first one, and with what the
    /// owned record path reports.
    #[test]
    fn duplicate_mp_reach_next_hop_keeps_the_first_on_a_dump_entry() {
        let attributes: Vec<u8> = [
            origin_igp(),
            as_path(&[3356, 174], AsnLength::Bits32),
            mp_reach([192, 0, 2, 200], [203, 0, 113]),
            mp_reach([192, 0, 2, 201], [203, 0, 113]),
        ]
        .concat();
        // RIB_IPV4_UNICAST for 203.0.113.0/24
        let wire = rib_record(2, 24, &[203, 0, 113], &attributes);

        let owned = owned_record_elems(&wire);
        assert_eq!(owned.len(), 1);
        assert_eq!(owned[0].next_hop, Some("192.0.2.200".parse().unwrap()));

        let mut parser = crate::BgpkitParser::from_reader(Cursor::new(wire));
        let mut seen = 0;
        while let Some(record) = parser.next_record_elems() {
            for elem in &record {
                assert_eq!(
                    elem.next_hop(),
                    Some("192.0.2.200".parse().unwrap()),
                    "the accessor must take the first MP_REACH_NLRI"
                );
                assert_eq!(
                    elem.to_bgp_elem(),
                    owned[0],
                    "the materialised element must match the owned path"
                );
                seen += 1;
            }
        }
        assert_eq!(seen, 1);
    }
}
