//! Borrowed attribute views over one element's attribute block.
//!
//! Each type here reads the bytes the record already holds and yields values on demand. The
//! iterators over a single attribute allocate nothing; the ones that merge or coalesce (`segments`)
//! reuse the owned model's inline storage and allocate only past it.

use super::*;

pub(super) fn wire_route_len(mut wire: &[u8]) -> usize {
    let mut total = 0usize;
    while wire.len() >= 2 {
        let seg_type = wire[0];
        let count = wire[1] as usize;
        match seg_type {
            AS_PATH_AS_SEQUENCE => total += count,
            AS_PATH_AS_SET => total += 1,
            _ => {}
        }
        wire = &wire[2 + count * 4..];
    }
    total
}

/// The global next hop of an `MP_REACH_NLRI` value.
///
/// The owned NLRI parser decides it: the families it accepts, the reserved octet, the next-hop
/// widths, and the RFC 6396 §4.3.4 rule that a dump's entry may omit the attribute's own address
/// family all behave here exactly as they do there. A body it rejects has no next hop, which is what
/// the owned element path reports too. It allocates the copied body and the prefix list it decodes.
pub(super) fn mp_reach_next_hop(
    value: &[u8],
    prefix: NetworkPrefix,
    afi: Afi,
    safi: Safi,
    add_path: bool,
    from_update: bool,
) -> Result<Option<IpAddr>, ()> {
    let prefix_list = [prefix];
    let (afi, safi, prefixes) = if from_update {
        (None, None, None)
    } else {
        (Some(afi), Some(safi), Some(&prefix_list[..]))
    };
    let decoded = crate::parser::bgp::attributes::parse_nlri(
        bytes::Bytes::copy_from_slice(value),
        &afi,
        &safi,
        &prefixes,
        true,
        add_path,
    )
    .map_err(|_| ())?;
    match decoded {
        crate::models::AttributeValue::MpReachNlri(nlri) => {
            Ok(nlri.next_hop.map(|next_hop| next_hop.global_addr()))
        }
        _ => Err(()),
    }
}

///////////////////////////////////////////////////////////////////////////////
// AS_PATH & Origin ASN Views
///////////////////////////////////////////////////////////////////////////////

#[derive(Clone, Copy, Debug)]
pub(super) enum AsPathSource<'a> {
    Absent,
    Single(&'a [u8]),
    /// Only an AS4_PATH was present: confederation segments are removed (RFC 6793 §6).
    SingleAs4(&'a [u8]),
    Merged {
        as_path: &'a [u8],
        as4_path: &'a [u8],
    },
}

/// Segment kind in a wire `AS_PATH` attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum AsPathSegmentType {
    AsSet,
    AsSequence,
    ConfedSequence,
    ConfedSet,
}

impl AsPathSegmentType {
    #[inline]
    fn from_wire(code: u8) -> Self {
        match code {
            AS_PATH_AS_SET => Self::AsSet,
            AS_PATH_AS_SEQUENCE => Self::AsSequence,
            AS_PATH_CONFED_SEQUENCE => Self::ConfedSequence,
            AS_PATH_CONFED_SET => Self::ConfedSet,
            // Every caller validates the path first, so this is unreachable today; a segment type
            // added later must not turn that into a panic.
            _ => Self::AsSequence,
        }
    }
}

/// Borrowed view over one segment in a wire `AS_PATH`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AsPathSegmentRef<'a> {
    seg_type: AsPathSegmentType,
    asn_bytes: &'a [u8],
}

/// Zero-allocation borrowed view over an element's effective `AS_PATH`.
///
/// Iterating an `AsPathView` yields every [`Asn`] across its wire segments in order, expanding
/// `AS_SET` (and confederation) segments inline on the fly without allocating. Call
/// [`segments`](Self::segments) to inspect segment boundaries or [`to_vec`](Self::to_vec) to
/// materialise an owned `Vec<Asn>`.
#[derive(Clone, Copy, Debug)]
pub struct AsPathView<'a> {
    pub(super) source: AsPathSource<'a>,
}

impl<'a> AsPathView<'a> {
    /// Returns `true` if a valid `AS_PATH` (or `AS4_PATH`) attribute is present on the element
    /// (including an empty 0-segment iBGP `AS_PATH`).
    #[inline]
    pub fn is_present(&self) -> bool {
        !matches!(self.source, AsPathSource::Absent)
    }

    /// Returns `true` if the path yields no AS numbers.
    ///
    /// Not the same question as [`AsPath::is_empty`], which asks whether the path has no *segments*:
    /// a path made of one empty segment has a segment and no ASN. The name says which one this is.
    #[inline]
    pub fn has_no_asns(&self) -> bool {
        self.iter().next().is_none()
    }

    /// Returns the path's segments after the same RFC 6793 merge and coalesce the owned [`AsPath`]
    /// applies, so their boundaries match `elem.as_path` exactly.
    ///
    /// A single-segment path keeps its ASNs inline; a path with more than one segment, or with a
    /// segment of more than six ASNs, allocates for the part that does not fit.
    #[inline]
    pub fn segments(&self) -> crate::models::SegmentIntoIter {
        match self.to_as_path() {
            Some(path) => path.into_segments_iter(),
            None => AsPath::default().into_segments_iter(),
        }
    }

    /// The wire segments this path is made of, without merging or coalescing them.
    #[inline]
    fn wire_segments(&self) -> AsPathSegments<'a> {
        match self.source {
            AsPathSource::Absent => AsPathSegments {
                lead: &[],
                lead_remaining: 0,
                tail: &[],
                tail_is_as4: false,
            },
            AsPathSource::Single(wire) => AsPathSegments {
                lead: &[],
                lead_remaining: 0,
                tail: wire,
                tail_is_as4: false,
            },
            AsPathSource::SingleAs4(wire) => AsPathSegments {
                lead: &[],
                lead_remaining: 0,
                tail: wire,
                tail_is_as4: true,
            },
            AsPathSource::Merged { as_path, as4_path } => AsPathSegments {
                lead: as_path,
                lead_remaining: wire_route_len(as_path) - wire_route_len(as4_path),
                tail: as4_path,
                tail_is_as4: true,
            },
        }
    }

    /// Returns a zero-allocation iterator over all [`Asn`]s in the path, expanding `AS_SET`
    /// segments inline on the fly.
    #[inline]
    pub fn iter(&self) -> AsPathIter<'a> {
        match self.source {
            AsPathSource::Absent => AsPathIter {
                cur_words: &[],
                segs: AsPathSegments {
                    lead: &[],
                    lead_remaining: 0,
                    tail: &[],
                    tail_is_as4: false,
                },
            },
            AsPathSource::Single(wire) => {
                if wire.len() >= 2 {
                    let count = wire[1] as usize;
                    let end = 2 + count * 4;
                    AsPathIter {
                        cur_words: bytes_as_be_u32_words(&wire[2..end]),
                        segs: AsPathSegments {
                            lead: &[],
                            lead_remaining: 0,
                            tail: &wire[end..],
                            tail_is_as4: false,
                        },
                    }
                } else {
                    AsPathIter {
                        cur_words: &[],
                        segs: AsPathSegments {
                            lead: &[],
                            lead_remaining: 0,
                            tail: &[],
                            tail_is_as4: false,
                        },
                    }
                }
            }
            AsPathSource::SingleAs4(_) | AsPathSource::Merged { .. } => AsPathIter {
                cur_words: &[],
                segs: self.wire_segments(),
            },
        }
    }

    /// Materialises all [`Asn`]s in this path (with `AS_SET` expanded in wire order) into a `Vec`.
    pub fn to_vec(&self) -> Vec<Asn> {
        self.iter().collect()
    }

    /// Converts this view into an owned `Option<AsPath>` matching [`BgpElem::as_path`](crate::BgpElem::as_path).
    pub fn to_as_path(&self) -> Option<AsPath> {
        match self.source {
            AsPathSource::Absent => None,
            AsPathSource::Single(wire) => Some(wire_to_owned_as_path(wire)),
            AsPathSource::SingleAs4(wire) => Some(wire_to_owned_as4_path(wire)),
            AsPathSource::Merged { as_path, as4_path } => {
                let p1 = wire_to_owned_as_path(as_path);
                let p2 = wire_to_owned_as_path(as4_path);
                Some(AsPath::merge_aspath_as4path(&p1, &p2))
            }
        }
    }
}

fn wire_to_owned_as_path(wire: &[u8]) -> AsPath {
    let mut out = AsPath::new();
    let mut rest = wire;
    while rest.len() >= 2 {
        let code = rest[0];
        let count = rest[1] as usize;
        let end = 2 + count * 4;
        let asns = bytes_as_be_u32_words(&rest[2..end])
            .iter()
            .map(|w| Asn::new_32bit(w.get()))
            .collect();
        let seg = match code {
            AS_PATH_AS_SET => Some(AsPathSegment::AsSet(asns)),
            AS_PATH_AS_SEQUENCE => Some(AsPathSegment::AsSequence(asns)),
            AS_PATH_CONFED_SEQUENCE => Some(AsPathSegment::ConfedSequence(asns)),
            AS_PATH_CONFED_SET => Some(AsPathSegment::ConfedSet(asns)),
            // Validated before this runs, so this arm is unreachable today; skipping is safer than
            // panicking if a later segment type reaches here.
            _ => None,
        };
        if let Some(seg) = seg {
            out.append_segment(seg);
        }
        rest = &rest[end..];
    }
    out
}

fn wire_to_owned_as4_path(wire: &[u8]) -> AsPath {
    AsPath::without_confed_segments(&wire_to_owned_as_path(wire))
}

impl<'a> IntoIterator for AsPathView<'a> {
    type Item = Asn;
    type IntoIter = AsPathIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a> IntoIterator for &AsPathView<'a> {
    type Item = Asn;
    type IntoIter = AsPathIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Iterator over borrowed [`AsPathSegmentRef`]s of an [`AsPathView`].
#[derive(Clone, Debug)]
pub(super) struct AsPathSegments<'a> {
    lead: &'a [u8],
    lead_remaining: usize,
    tail: &'a [u8],
    /// Tail is AS4_PATH: RFC 6793 §6 removes confederation segments.
    tail_is_as4: bool,
}

impl<'a> AsPathSegments<'a> {
    /// The next segment of the leading `AS_PATH` part the merge prepends, or `None` when that part
    /// contributes nothing more (either it is used up, or the merge boundary has been reached).
    #[inline]
    fn next_lead(&mut self) -> Option<AsPathSegmentRef<'a>> {
        if self.lead.len() < 2 {
            return None;
        }
        let code = self.lead[0];
        let count = self.lead[1] as usize;
        let end = 2 + count * 4;
        // Every caller validates the attribute before it builds this, so `end` fits today. Stopping
        // instead of slicing past the end keeps a caller that skips validation from turning an input
        // count into a panic.
        if end > self.lead.len() {
            self.lead = &[];
            return None;
        }

        let seg_type = AsPathSegmentType::from_wire(code);
        let route_asns = match seg_type {
            AsPathSegmentType::AsSequence => count,
            AsPathSegmentType::AsSet => 1,
            AsPathSegmentType::ConfedSequence | AsPathSegmentType::ConfedSet => 0,
        };

        if route_asns == 0 {
            // RFC 6793 §4.2.3 keeps a confederation segment that is leading or adjacent to the
            // prepended part, even when the prepended count is already zero.
            let asn_bytes = &self.lead[2..end];
            self.lead = &self.lead[end..];
            return Some(AsPathSegmentRef {
                seg_type,
                asn_bytes,
            });
        }

        if self.lead_remaining == 0 {
            // The first route-bearing segment past the boundary belongs to the AS4_PATH side of the
            // merge, so the AS_PATH part ends here and reading continues in `tail`.
            self.lead = &[];
            return None;
        }

        if route_asns <= self.lead_remaining {
            let asn_bytes = &self.lead[2..end];
            self.lead = &self.lead[end..];
            self.lead_remaining -= route_asns;
            return Some(AsPathSegmentRef {
                seg_type,
                asn_bytes,
            });
        }

        // Only an AS_SEQUENCE can exceed the remaining count: an AS_SET counts as one route ASN and
        // a confederation segment as none. Cut it after the remaining ASNs and stop; a confederation
        // segment cannot follow an AS_SEQUENCE in a legal path, so nothing past it can be adjacent to
        // the prepended part.
        let take = self.lead_remaining * 4;
        let asn_bytes = &self.lead[2..2 + take];
        self.lead = &[];
        self.lead_remaining = 0;
        Some(AsPathSegmentRef {
            seg_type,
            asn_bytes,
        })
    }
}

impl<'a> Iterator for AsPathSegments<'a> {
    type Item = AsPathSegmentRef<'a>;

    /// Yields the segments in `AsPath::merge_aspath_as4path` order: the leading part of `AS_PATH`
    /// the merge prepends (cut where RFC 6793 §4.2.3 cuts it), then `AS4_PATH`.
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if let Some(segment) = self.next_lead() {
            return Some(segment);
        }

        // RFC 6793 §6 removes confederation segments from AS4_PATH before the
        // merge, so skip them while walking the tail.
        loop {
            if self.tail.len() < 2 {
                return None;
            }
            let code = self.tail[0];
            let count = self.tail[1] as usize;
            let end = 2 + count * 4;
            if end > self.tail.len() {
                self.tail = &[];
                return None;
            }
            let asn_bytes = &self.tail[2..end];
            self.tail = &self.tail[end..];
            let seg_type = AsPathSegmentType::from_wire(code);
            if self.tail_is_as4
                && matches!(
                    seg_type,
                    AsPathSegmentType::ConfedSequence | AsPathSegmentType::ConfedSet
                )
            {
                continue;
            }
            return Some(AsPathSegmentRef {
                seg_type,
                asn_bytes,
            });
        }
    }
}

/// Iterator over [`Asn`]s in an [`AsPathView`], expanding `AS_SET` segments on the fly.
#[derive(Clone, Debug)]
pub struct AsPathIter<'a> {
    cur_words: &'a [BeU32],
    segs: AsPathSegments<'a>,
}

impl<'a> Iterator for AsPathIter<'a> {
    type Item = Asn;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some((first, rest)) = self.cur_words.split_first() {
                self.cur_words = rest;
                return Some(Asn::new_32bit(first.get()));
            }
            let seg = self.segs.next()?;
            self.cur_words = bytes_as_be_u32_words(seg.asn_bytes);
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum OriginsRepr<'a> {
    Absent,
    Empty,
    One(Asn),
    Set(&'a [BeU32]),
}

#[inline]
pub(super) fn single_wire_origins(wire: &[u8]) -> AsnsView<'_> {
    // Fast path (99.99% of RIB entries): single non-empty AS_SEQUENCE segment.
    if wire.len() >= 6 && wire[0] == AS_PATH_AS_SEQUENCE && 2 + (wire[1] as usize) * 4 == wire.len()
    {
        let last = wire.len() - 4;
        let asn = Asn::new_32bit(u32::from_be_bytes([
            wire[last],
            wire[last + 1],
            wire[last + 2],
            wire[last + 3],
        ]));
        return AsnsView {
            repr: OriginsRepr::One(asn),
        };
    }

    let mut rest = wire;
    let mut last_seg: Option<(u8, &[u8])> = None;
    while rest.len() >= 2 {
        let code = rest[0];
        let count = rest[1] as usize;
        let end = 2 + count * 4;
        last_seg = Some((code, &rest[2..end]));
        rest = &rest[end..];
    }

    let repr = match last_seg {
        Some((AS_PATH_AS_SEQUENCE, bytes)) if bytes.len() >= 4 => {
            let i = bytes.len() - 4;
            OriginsRepr::One(Asn::new_32bit(u32::from_be_bytes([
                bytes[i],
                bytes[i + 1],
                bytes[i + 2],
                bytes[i + 3],
            ])))
        }
        Some((AS_PATH_AS_SET, bytes)) if !bytes.is_empty() => {
            OriginsRepr::Set(bytes_as_be_u32_words(bytes))
        }
        _ => OriginsRepr::Empty,
    };
    AsnsView { repr }
}

/// Zero-allocation origins of an AS4_PATH-only element: confederation segments are skipped.
#[inline]
pub(super) fn single_as4_wire_origins(wire: &[u8]) -> AsnsView<'_> {
    let mut rest = wire;
    let mut last_seg: Option<(u8, &[u8])> = None;
    while rest.len() >= 2 {
        let code = rest[0];
        let count = rest[1] as usize;
        let end = 2 + count * 4;
        if end > rest.len() {
            break;
        }
        let bytes = &rest[2..end];
        rest = &rest[end..];
        if matches!(code, AS_PATH_CONFED_SEQUENCE | AS_PATH_CONFED_SET) {
            continue;
        }
        last_seg = Some((code, bytes));
    }
    let repr = match last_seg {
        Some((AS_PATH_AS_SEQUENCE, bytes)) if bytes.len() >= 4 => {
            let i = bytes.len() - 4;
            OriginsRepr::One(Asn::new_32bit(u32::from_be_bytes([
                bytes[i],
                bytes[i + 1],
                bytes[i + 2],
                bytes[i + 3],
            ])))
        }
        Some((AS_PATH_AS_SET, bytes)) if !bytes.is_empty() => {
            OriginsRepr::Set(bytes_as_be_u32_words(bytes))
        }
        _ => OriginsRepr::Empty,
    };
    AsnsView { repr }
}

/// Compute exact post-`coalesce()` origin ASNs of RFC 6793 merged `(as_path, as4_path)` without
/// allocating.
#[cold]
pub(super) fn merged_wire_origins<'a>(as_path: &'a [u8], as4_path: &'a [u8]) -> AsnsView<'a> {
    #[derive(Clone, Copy)]
    enum LastCoalesced<'b> {
        None,
        EmptySeq,
        NonEmptyAsSeq(Asn),
        NonEmptyConfedSeq,
        AsSet(&'b [BeU32]),
        ConfedSet,
    }

    let segs = AsPathSegments {
        lead: as_path,
        lead_remaining: wire_route_len(as_path) - wire_route_len(as4_path),
        tail: as4_path,
        tail_is_as4: true,
    };

    let mut state = LastCoalesced::None;
    for seg in segs {
        let next_state = match seg.seg_type {
            AsPathSegmentType::AsSequence => {
                if seg.asn_bytes.len() >= 4 {
                    let i = seg.asn_bytes.len() - 4;
                    LastCoalesced::NonEmptyAsSeq(Asn::new_32bit(u32::from_be_bytes([
                        seg.asn_bytes[i],
                        seg.asn_bytes[i + 1],
                        seg.asn_bytes[i + 2],
                        seg.asn_bytes[i + 3],
                    ])))
                } else {
                    LastCoalesced::EmptySeq
                }
            }
            AsPathSegmentType::ConfedSequence => {
                if seg.asn_bytes.is_empty() {
                    LastCoalesced::EmptySeq
                } else {
                    LastCoalesced::NonEmptyConfedSeq
                }
            }
            AsPathSegmentType::AsSet => LastCoalesced::AsSet(bytes_as_be_u32_words(seg.asn_bytes)),
            AsPathSegmentType::ConfedSet => LastCoalesced::ConfedSet,
        };

        // Mirrors `AsPathSegment::merge_in_place` in `AsPath::coalesce`.
        state = match (state, next_state) {
            (LastCoalesced::None, y) | (LastCoalesced::EmptySeq, y) => y,
            (x, LastCoalesced::EmptySeq) => x,
            (_, y) => y,
        };
    }

    let repr = match state {
        LastCoalesced::NonEmptyAsSeq(asn) => OriginsRepr::One(asn),
        LastCoalesced::AsSet(words) if !words.is_empty() => OriginsRepr::Set(words),
        _ => OriginsRepr::Empty,
    };
    AsnsView { repr }
}

/// Zero-allocation view over the originating ASNs of an element's `AS_PATH`.
#[derive(Clone, Copy, Debug)]
pub struct AsnsView<'a> {
    pub(super) repr: OriginsRepr<'a>,
}

impl<'a> AsnsView<'a> {
    /// Returns `true` when the element carries a valid `AS_PATH` (matching
    /// `elem.origin_asns.is_some()` on [`BgpElem`](crate::BgpElem)).
    #[inline]
    pub fn is_present(&self) -> bool {
        !matches!(self.repr, OriginsRepr::Absent)
    }

    /// Returns the number of originating ASNs (`0`, `1`, or the cardinality of a trailing
    /// `AS_SET`).
    #[inline]
    pub fn len(&self) -> usize {
        match self.repr {
            OriginsRepr::Absent | OriginsRepr::Empty => 0,
            OriginsRepr::One(_) => 1,
            OriginsRepr::Set(words) => words.len(),
        }
    }

    /// Returns `true` if there are zero originating ASNs.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns an iterator over the originating [`Asn`]s without allocating.
    #[inline]
    pub fn iter(&self) -> AsnsIter<'a> {
        AsnsIter { repr: self.repr }
    }

    /// Materialises the originating [`Asn`]s into a `Vec<Asn>`.
    pub fn to_vec(&self) -> Vec<Asn> {
        self.iter().collect()
    }
}

impl<'a> IntoIterator for AsnsView<'a> {
    type Item = Asn;
    type IntoIter = AsnsIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a> IntoIterator for &AsnsView<'a> {
    type Item = Asn;
    type IntoIter = AsnsIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Iterator over originating [`Asn`]s from [`AsnsView`].
#[derive(Clone, Debug)]
pub struct AsnsIter<'a> {
    repr: OriginsRepr<'a>,
}

impl<'a> Iterator for AsnsIter<'a> {
    type Item = Asn;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.repr {
            OriginsRepr::Absent | OriginsRepr::Empty => None,
            OriginsRepr::One(asn) => {
                let out = *asn;
                self.repr = OriginsRepr::Empty;
                Some(out)
            }
            OriginsRepr::Set(words) => {
                let (first, rest) = words.split_first()?;
                *words = rest;
                Some(Asn::new_32bit(first.get()))
            }
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = match self.repr {
            OriginsRepr::Absent | OriginsRepr::Empty => 0,
            OriginsRepr::One(_) => 1,
            OriginsRepr::Set(words) => words.len(),
        };
        (len, Some(len))
    }
}

impl ExactSizeIterator for AsnsIter<'_> {}

///////////////////////////////////////////////////////////////////////////////
// Communities View
///////////////////////////////////////////////////////////////////////////////

/// Cast a byte slice whose length is a multiple of 4 into a zero-copy slice of unaligned
/// network-byte-order 32-bit words (`zerocopy::big_endian::U32`) without `unsafe`.
///
/// If `bytes.len()` is not a multiple of 4, returns an empty slice.
#[inline]
pub(super) fn bytes_as_be_u32_words(bytes: &[u8]) -> &[BeU32] {
    if !bytes.len().is_multiple_of(4) {
        return &[];
    }
    <[BeU32]>::ref_from_bytes(bytes).unwrap_or(&[])
}

/// Borrowed view over an element's BGP community attributes (`COMMUNITIES`,
/// `EXTENDED_COMMUNITIES`, `IPV6_ADDRESS_SPECIFIC_EXTENDED_COMMUNITIES`, and
/// `LARGE_COMMUNITIES`).
///
/// Note on wire layout: BGP attributes in MRT bodies sit at arbitrary 1-byte alignments, store
/// integers in network byte order (big-endian), and split plain, extended, and large communities
/// across distinct TLV attributes. Consequently, a native `&[u32]` slice cannot borrow the wire
/// bytes directly on little-endian hosts without copying. Instead, `CommunitiesView` borrows the
/// attribute bytes directly and exposes a zero-allocation [`iter`](Self::iter) that decodes each
/// community in place.
#[derive(Clone, Copy, Debug)]
pub struct CommunitiesView<'a> {
    pub(super) attr_bytes: &'a [u8],
}

impl<'a> CommunitiesView<'a> {
    /// Returns `true` if the element carries no communities of any kind.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }

    /// Iterates over all [`MetaCommunity`] values in wire attribute order, matching
    /// [`BgpElem::communities`](crate::BgpElem::communities).
    #[inline]
    pub fn iter(&self) -> CommunitiesIter<'a> {
        CommunitiesIter {
            rest_attrs: self.attr_bytes,
            cur_kind: ActiveCommunityAttr::None,
        }
    }
}

impl<'a> IntoIterator for CommunitiesView<'a> {
    type Item = MetaCommunity;
    type IntoIter = CommunitiesIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a> IntoIterator for &CommunitiesView<'a> {
    type Item = MetaCommunity;
    type IntoIter = CommunitiesIter<'a>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Where the next attribute in a block sits, or why the block cannot be walked further.
pub(super) enum AttrStep {
    /// The block ends here.
    End,
    /// The attribute whose header starts here declares more bytes than the block holds. `available`
    /// is what remains after its header.
    Truncated {
        code: u8,
        declared: usize,
        available: usize,
    },
    /// One attribute: its type code and the byte range of its value within the block.
    Attr {
        code: u8,
        value_start: usize,
        value_end: usize,
    },
}

/// How far into an attribute block a decoder can read, and what stopped it.
pub(super) enum AttrBlockScan {
    /// The block is usable up to `usable_len`. `truncated` is set when the attribute at that offset
    /// declares more bytes than the block holds: the owned walker keeps what it already read there.
    Usable {
        usable_len: usize,
        truncated: Option<(u8, usize, usize)>,
    },
    /// A header cannot be read at all, so the offset of the next attribute is unknown and the owned
    /// path fails the record.
    Unreadable,
}

/// Read an attribute block once, reporting where a decoder has to stop and why.
///
/// This is the only walk that decides where a block ends: `attribute_block_walks` asks it whether the
/// record survives, and an element takes its usable prefix from it, so the decode loop cannot
/// disagree with the gate that let the element exist.
pub(super) fn scan_attr_block(bytes: &[u8]) -> AttrBlockScan {
    let mut pos = 0usize;
    loop {
        // Fewer than three octets left: no header fits, and the owned walker accepts what it read.
        if pos + 3 > bytes.len() {
            return AttrBlockScan::Usable {
                usable_len: pos,
                truncated: None,
            };
        }
        // Three octets with the extended-length flag set cannot even name the header's length.
        if bytes[pos] & AttrFlags::EXTENDED.bits() != 0 && pos + 4 > bytes.len() {
            return AttrBlockScan::Unreadable;
        }
        match step_attr(bytes, pos) {
            AttrStep::End => {
                return AttrBlockScan::Usable {
                    usable_len: pos,
                    truncated: None,
                }
            }
            AttrStep::Truncated {
                code,
                declared,
                available,
            } => {
                return AttrBlockScan::Usable {
                    usable_len: pos,
                    truncated: Some((code, declared, available)),
                }
            }
            AttrStep::Attr { value_end, .. } => pos = value_end,
        }
    }
}

/// The type code, the offset the value starts at, and the offset it ends at, for the attribute at
/// `pos`, when it fits in the block.
pub(super) fn next_attr_bounds(bytes: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    match step_attr(bytes, pos) {
        AttrStep::Attr {
            code,
            value_start,
            value_end,
        } => Some((code, value_start, value_end)),
        AttrStep::Truncated { .. } | AttrStep::End => None,
    }
}

/// Decode the attribute header at `pos` without copying anything.
///
/// The block ends at a header that does not fit, which is how a block with a stray trailing byte or two
/// is read: the owned decoder accepts it and stops there too.
pub(super) fn step_attr(bytes: &[u8], pos: usize) -> AttrStep {
    if pos + 3 > bytes.len() {
        return AttrStep::End;
    }
    let flags = bytes[pos];
    let code = bytes[pos + 1];
    let (header_len, declared) = if (flags & AttrFlags::EXTENDED.bits()) == 0 {
        (3usize, bytes[pos + 2] as usize)
    } else {
        if pos + 4 > bytes.len() {
            return AttrStep::End;
        }
        (
            4usize,
            u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize,
        )
    };
    let value_start = pos + header_len;
    let value_end = value_start + declared;
    if value_end > bytes.len() {
        return AttrStep::Truncated {
            code,
            declared,
            available: bytes.len() - value_start,
        };
    }
    AttrStep::Attr {
        code,
        value_start,
        value_end,
    }
}

#[inline]
pub(super) fn next_attr_tlv(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (code, header_len, value_end) = next_attr_bounds(bytes, 0)?;
    Some((code, &bytes[header_len..value_end], &bytes[value_end..]))
}

#[derive(Clone, Debug)]
enum ActiveCommunityAttr<'a> {
    None,
    Plain(&'a [BeU32]),
    Extended(&'a [u8]),
    Ipv6Extended(&'a [u8]),
    /// `all` is the complete large-community attribute and `words` the
    /// unprocessed remainder; duplicates are detected by scanning `all`
    /// without allocating.
    Large {
        all: &'a [BeU32],
        words: &'a [BeU32],
    },
}

/// Iterator over all [`MetaCommunity`] items in wire attribute order.
#[derive(Clone, Debug)]
pub struct CommunitiesIter<'a> {
    rest_attrs: &'a [u8],
    cur_kind: ActiveCommunityAttr<'a>,
}

impl Iterator for CommunitiesIter<'_> {
    type Item = MetaCommunity;

    #[inline]
    fn next(&mut self) -> Option<MetaCommunity> {
        loop {
            match &mut self.cur_kind {
                ActiveCommunityAttr::Plain(words) => {
                    if let Some((first, rest)) = words.split_first() {
                        *words = rest;
                        return Some(MetaCommunity::Plain(
                            crate::parser::bgp::attributes::decode_regular_community(first.get()),
                        ));
                    }
                }
                ActiveCommunityAttr::Extended(bytes) => {
                    if bytes.len() >= 8 {
                        let mut chunk = &bytes[..8];
                        *bytes = &bytes[8..];
                        let community =
                            crate::parser::bgp::attributes::parse_extended_community_one(
                                &mut chunk,
                            )
                            .unwrap_or(ExtendedCommunity::Raw([0u8; 8]));
                        // RFC 10005 §4: ignore a negative Link Bandwidth community.
                        if matches!(
                            &community,
                            ExtendedCommunity::LinkBandwidth(link_bandwidth)
                                if link_bandwidth.bandwidth < 0.0
                        ) {
                            continue;
                        }
                        return Some(MetaCommunity::Extended(community));
                    }
                }
                ActiveCommunityAttr::Ipv6Extended(bytes) => {
                    if bytes.len() >= 20 {
                        let mut chunk = &bytes[..20];
                        *bytes = &bytes[20..];
                        if let Ok(item) =
                            crate::parser::bgp::attributes::parse_ipv6_extended_community_one(
                                &mut chunk,
                            )
                        {
                            return Some(MetaCommunity::Ipv6Extended(item));
                        }
                    }
                }
                ActiveCommunityAttr::Large { all, words } => {
                    if words.len() >= 3 {
                        let ga = words[0].get();
                        let d0 = words[1].get();
                        let d1 = words[2].get();
                        let start = all.len() - words.len();
                        *words = &words[3..];
                        let mut duplicate = false;
                        let mut index = 0;
                        while index + 2 < start {
                            if all[index].get() == ga
                                && all[index + 1].get() == d0
                                && all[index + 2].get() == d1
                            {
                                duplicate = true;
                                break;
                            }
                            index += 3;
                        }
                        if duplicate {
                            continue;
                        }
                        return Some(MetaCommunity::Large(LargeCommunity::new(ga, [d0, d1])));
                    }
                }
                ActiveCommunityAttr::None => {}
            }

            self.cur_kind = ActiveCommunityAttr::None;
            let (code, val, next_rest) = next_attr_tlv(self.rest_attrs)?;
            self.rest_attrs = next_rest;
            match AttrType::from(code) {
                AttrType::COMMUNITIES if val.len().is_multiple_of(4) => {
                    self.cur_kind = ActiveCommunityAttr::Plain(bytes_as_be_u32_words(val));
                }
                AttrType::EXTENDED_COMMUNITIES if val.len().is_multiple_of(8) => {
                    self.cur_kind = ActiveCommunityAttr::Extended(val);
                }
                AttrType::IPV6_ADDRESS_SPECIFIC_EXTENDED_COMMUNITIES
                    if val.len().is_multiple_of(20) =>
                {
                    self.cur_kind = ActiveCommunityAttr::Ipv6Extended(val);
                }
                AttrType::LARGE_COMMUNITIES if val.len().is_multiple_of(12) => {
                    let words = bytes_as_be_u32_words(val);
                    self.cur_kind = ActiveCommunityAttr::Large { all: words, words };
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod merged_lead_tests {
    use super::*;

    /// One wire segment; `kind` is the wire type code, and confederation segments carry their ASNs
    /// the same way a sequence does but contribute none to the route length.
    fn seg(kind: u8, asns: &[u32]) -> Vec<u8> {
        let mut out = vec![kind, asns.len() as u8];
        for asn in asns {
            out.extend_from_slice(&asn.to_be_bytes());
        }
        out
    }

    fn seg_type_code(seg_type: AsPathSegmentType) -> u8 {
        match seg_type {
            AsPathSegmentType::AsSet => AS_PATH_AS_SET,
            AsPathSegmentType::AsSequence => AS_PATH_AS_SEQUENCE,
            AsPathSegmentType::ConfedSequence => AS_PATH_CONFED_SEQUENCE,
            AsPathSegmentType::ConfedSet => AS_PATH_CONFED_SET,
        }
    }

    fn owned_seg_code(seg: &AsPathSegment) -> u8 {
        match seg {
            AsPathSegment::AsSet(_) => AS_PATH_AS_SET,
            AsPathSegment::AsSequence(_) => AS_PATH_AS_SEQUENCE,
            AsPathSegment::ConfedSequence(_) => AS_PATH_CONFED_SEQUENCE,
            AsPathSegment::ConfedSet(_) => AS_PATH_CONFED_SET,
        }
    }

    fn words(bytes: &[u8]) -> Vec<u32> {
        bytes_as_be_u32_words(bytes)
            .iter()
            .map(|word| word.get())
            .collect()
    }

    /// The borrowed segments as `(wire type, ASNs)`, built the way `AsPathView` builds them.
    fn borrowed_segments(as_path: &[u8], as4_path: &[u8]) -> Vec<(u8, Vec<u32>)> {
        let segs = AsPathSegments {
            lead: as_path,
            lead_remaining: wire_route_len(as_path) - wire_route_len(as4_path),
            tail: as4_path,
            tail_is_as4: true,
        };
        segs.map(|seg| (seg_type_code(seg.seg_type), words(seg.asn_bytes)))
            .collect()
    }

    /// `AsPath::merge_aspath_as4path` on the same two wire paths.
    fn owned_segments(as_path: &[u8], as4_path: &[u8]) -> Vec<(u8, Vec<u32>)> {
        let merged = AsPath::merge_aspath_as4path(
            &wire_to_owned_as_path(as_path),
            &wire_to_owned_as_path(as4_path),
        );
        merged
            .segments
            .iter()
            .map(|seg| {
                (
                    owned_seg_code(seg),
                    seg.as_ref().iter().map(|asn| asn.to_u32()).collect(),
                )
            })
            .collect()
    }

    /// The rule `AsPath::coalesce` applies, on the borrowed list.
    ///
    /// `AsPathSegments` yields the merge's segments before coalescing, because the ASN stream it
    /// feeds is the same either way; applying the rule here is what makes the two lists comparable
    /// boundary for boundary.
    fn coalesce(segs: Vec<(u8, Vec<u32>)>) -> Vec<(u8, Vec<u32>)> {
        let mut out: Vec<(u8, Vec<u32>)> = Vec::new();
        for (code, asns) in segs {
            let is_sequence = matches!(code, AS_PATH_AS_SEQUENCE | AS_PATH_CONFED_SEQUENCE);
            if is_sequence && asns.is_empty() {
                continue;
            }
            match out.last_mut() {
                Some((prev_code, prev_asns)) if is_sequence && *prev_code == code => {
                    prev_asns.extend(asns);
                }
                _ => out.push((code, asns)),
            }
        }
        out
    }

    fn flatten(segs: &[(u8, Vec<u32>)]) -> Vec<u32> {
        segs.iter()
            .flat_map(|(_, asns)| asns.iter().copied())
            .collect()
    }

    /// Pin the borrowed iterator to the owned merge: the ASN stream must be identical, and so must
    /// the segment boundaries once the pre-coalesce list is coalesced. `AsPathView::iter`,
    /// `to_vec` and `has_no_asns` read the ASN stream, while `segments` and `to_as_path` read the
    /// coalesced one, so a disagreement is observable through either pair.
    fn assert_matches_owned_merge(as_path: &[u8], as4_path: &[u8]) {
        let borrowed = borrowed_segments(as_path, as4_path);
        let owned = owned_segments(as_path, as4_path);
        assert_eq!(
            flatten(&borrowed),
            flatten(&owned),
            "borrowed ASN stream differs from the owned merge"
        );
        assert_eq!(
            coalesce(borrowed),
            owned,
            "borrowed segments differ from the owned merge"
        );
    }

    fn origins(as_path: &[u8], as4_path: &[u8]) -> Vec<u32> {
        merged_wire_origins(as_path, as4_path)
            .to_vec()
            .into_iter()
            .map(|asn| asn.to_u32())
            .collect()
    }

    /// RFC 6793 §4.2.3 keeps a leading AS_CONFED_SEQUENCE even when nothing is prepended, so the
    /// borrowed view must emit it at `lead_remaining == 0` instead of dropping it.
    #[test]
    fn merged_lead_keeps_a_leading_confederation_segment() {
        let as_path = [
            seg(AS_PATH_CONFED_SEQUENCE, &[64512]),
            seg(AS_PATH_AS_SEQUENCE, &[23456]),
        ]
        .concat();
        let as4_path = seg(AS_PATH_AS_SEQUENCE, &[70000]);

        assert_eq!(
            wire_route_len(&as_path) - wire_route_len(&as4_path),
            0,
            "this shape is the zero-prepend case the guard has to cover"
        );
        assert_eq!(
            borrowed_segments(&as_path, &as4_path),
            vec![
                (AS_PATH_CONFED_SEQUENCE, vec![64512]),
                (AS_PATH_AS_SEQUENCE, vec![70000]),
            ]
        );
        assert_eq!(origins(&as_path, &as4_path), vec![70000]);
        assert_matches_owned_merge(&as_path, &as4_path);
    }

    /// A confederation segment adjacent to the prepended part survives as well, and the borrowed
    /// origin view must agree that a trailing one contributes no origin.
    #[test]
    fn merged_lead_keeps_a_confederation_segment_after_the_prepended_part() {
        let as_path = [
            seg(AS_PATH_AS_SEQUENCE, &[64500]),
            seg(AS_PATH_CONFED_SEQUENCE, &[64512]),
        ]
        .concat();
        let as4_path: Vec<u8> = Vec::new();

        assert_eq!(
            borrowed_segments(&as_path, &as4_path),
            vec![
                (AS_PATH_AS_SEQUENCE, vec![64500]),
                (AS_PATH_CONFED_SEQUENCE, vec![64512]),
            ]
        );
        assert!(origins(&as_path, &as4_path).is_empty());
        assert_matches_owned_merge(&as_path, &as4_path);
    }

    /// A straddling AS_SEQUENCE is cut after the remaining count; the segment's own count field
    /// still describes the full segment, so the iterator must not index past the cut.
    #[test]
    fn merged_lead_cuts_a_straddling_sequence() {
        let as_path = seg(AS_PATH_AS_SEQUENCE, &[1, 2, 3]);
        let as4_path = seg(AS_PATH_AS_SEQUENCE, &[70000]);

        assert_eq!(wire_route_len(&as_path) - wire_route_len(&as4_path), 2);
        assert_eq!(
            borrowed_segments(&as_path, &as4_path),
            vec![
                (AS_PATH_AS_SEQUENCE, vec![1, 2]),
                (AS_PATH_AS_SEQUENCE, vec![70000]),
            ]
        );
        assert_eq!(origins(&as_path, &as4_path), vec![70000]);
        assert_matches_owned_merge(&as_path, &as4_path);
    }
}
