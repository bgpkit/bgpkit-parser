//! One borrowed element inside a [`RecordElems`](super::RecordElems) batch.
//!
//! Every accessor reads the record's own bytes; the type itself owns nothing.

use super::*;

/// Packed `as_path_slot` bit marking an AS4_PATH-only span.
const AS4_ONLY_FLAG: u64 = 1 << 32;

/// Borrowed view over a single BGP element inside a [`RecordElems`] batch.
///
/// Attributes are decoded lazily from `attr_bytes` when their accessors are called. The AS path and
/// community accessors do not allocate; `next_hop()` allocates for a dump entry whose next hop comes
/// from `MP_REACH_NLRI`, and materialising an element (`to_bgp_elem`) allocates, since the result
/// owns its AS path and communities.
/// Whether an AGGREGATOR value carries AS_TRANS (23456): `Some(true)` for
/// AS_TRANS, `Some(false)` for another 4-octet AS, `None` when the value is not
/// a recognized 6- or 8-octet AGGREGATOR.
fn aggregator_wire_is_as_trans(value: &[u8]) -> Option<bool> {
    // ElemRef serves 4-octet-ASN records only, where a decodable AGGREGATOR is
    // exactly 8 octets; 6-octet values fall back to Raw on the owned path.
    let asn = match value.len() {
        8 => u32::from_be_bytes([value[0], value[1], value[2], value[3]]),
        _ => return None,
    };
    Some(asn == 23456)
}

#[derive(Clone)]
pub struct ElemRef<'a> {
    attr_bytes: &'a [u8],
    peer_ip: IpAddr,
    peer_asn: Asn,
    peer_bgp_id: Option<BgpIdentifier>,
    as_path_slot: Cell<u64>,
    timestamp: f64,
    prefix: IpNet,
    /// The ADD-PATH identifier the announcement carried, if any. A dump's entry has none.
    path_id: Option<u32>,
    flags: u8,
    elem_type: ElemType,
    /// The next hop for this update element, decoded once for the record and chosen by the
    /// element's source: NEXT_HOP for classic NLRI, MP_REACH for MP_REACH_NLRI prefixes.
    update_next_hop: Option<IpAddr>,
    /// The attribute the block ended at, when its value ran past the end: reported once, the first
    /// time this element needs its attributes.
    truncated: Option<(u8, u16, u32)>,
    warned_truncation: Cell<bool>,
}

impl std::fmt::Debug for ElemRef<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The derived form printed the raw attribute bytes and the lazily filled cache slot, which
        // changed between two calls on the same element.
        f.debug_struct("ElemRef")
            .field("elem_type", &self.elem_type)
            .field("timestamp", &self.timestamp)
            .field("peer_ip", &self.peer_ip)
            .field("peer_asn", &self.peer_asn)
            .field("prefix", &self.prefix())
            .finish_non_exhaustive()
    }
}

// Structural invariant: none of the borrowed view types own heap allocations or require Drop.
const _: () = assert!(!std::mem::needs_drop::<ElemRef<'static>>());
const _: () = assert!(!std::mem::needs_drop::<AsPathView<'static>>());
const _: () = assert!(!std::mem::needs_drop::<AsnsView<'static>>());
const _: () = assert!(!std::mem::needs_drop::<CommunitiesView<'static>>());
// A borrowed element carries its peer inline so one type serves both dumps and updates.
const _: () = assert!(std::mem::size_of::<ElemRef<'static>>() <= 128);

impl<'a> ElemRef<'a> {
    #[inline]
    pub(super) fn new(
        prefix: NetworkPrefix,
        peer: &'a Peer,
        originated_time: u32,
        flags: u8,
        attr_bytes: &'a [u8],
        truncated: Option<(u8, u16, u32)>,
    ) -> Self {
        Self {
            attr_bytes,
            peer_ip: peer.peer_ip,
            peer_asn: peer.peer_asn,
            peer_bgp_id: Some(peer.peer_bgp_id),
            as_path_slot: Cell::new(SLOT_UNSCANNED),
            timestamp: originated_time as f64,
            prefix: prefix.prefix,
            path_id: prefix.path_id,
            flags,
            elem_type: ElemType::ANNOUNCE,
            update_next_hop: None,
            truncated,
            warned_truncation: Cell::new(false),
        }
    }

    /// An element of a `BGP4MP` update: the peer and the time come from the record header.
    #[inline]
    pub(super) fn new_update(
        entry: &UpdateEntry,
        peer_ip: IpAddr,
        peer_asn: Asn,
        timestamp: f64,
        attr_bytes: &'a [u8],
        next_hop: Option<IpAddr>,
    ) -> Self {
        Self {
            attr_bytes,
            peer_ip,
            peer_asn,
            peer_bgp_id: None,
            as_path_slot: Cell::new(SLOT_UNSCANNED),
            timestamp,
            prefix: entry.prefix.prefix,
            path_id: entry.prefix.path_id,
            flags: entry.flags | FLAG_UPDATE,
            elem_type: entry.elem_type,
            update_next_hop: next_hop,
            // An update's elements share one attribute block, which the record-level walk reports.
            truncated: None,
            warned_truncation: Cell::new(false),
        }
    }

    #[inline]
    fn afi(&self) -> Afi {
        if (self.flags & FLAG_AFI_IPV6) != 0 {
            Afi::Ipv6
        } else {
            Afi::Ipv4
        }
    }

    #[inline]
    fn safi(&self) -> Safi {
        if (self.flags & FLAG_SAFI_MULTICAST) != 0 {
            Safi::Multicast
        } else {
            Safi::Unicast
        }
    }

    /// The family `NEXT_HOP` is encoded with: the record's for a dump, IPv4 for an update.
    #[inline]
    fn next_hop_afi(&self) -> Afi {
        if (self.flags & FLAG_UPDATE) != 0 {
            Afi::Ipv4
        } else {
            self.afi()
        }
    }

    #[inline]
    fn is_add_path(&self) -> bool {
        (self.flags & (FLAG_ADD_PATH | FLAG_ATTR_ADD_PATH)) != 0
    }

    /// Report the attribute this element's block ended at, once.
    #[inline]
    fn note_truncation(&self) {
        if let Some((code, declared, available)) = self.truncated {
            self.warn_truncated_attr_once(code, declared as usize, available as usize);
        }
    }

    #[cold]
    #[inline(never)]
    fn warn_truncated_attr_once(&self, raw_code: u8, attr_length: usize, bytes_left: usize) {
        // An update's elements all share one attribute block, which the record-level walk reports;
        // warning per element would repeat the same line for every prefix the record carries.
        if (self.flags & FLAG_UPDATE) != 0 {
            return;
        }
        if !self.warned_truncation.replace(true) {
            let attr_type = AttrType::from(raw_code);
            warn!(
                "{:?} attribute encodes a length ({}) that is longer than the remaining attribute data ({}). Skipping remaining attribute data for BGP message",
                attr_type, attr_length, bytes_left
            );
        }
    }

    #[cold]
    #[inline(never)]
    fn scan_merged_as_paths(&self) -> (&'a [u8], &'a [u8]) {
        let bytes = self.attr_bytes;
        let mut pos = 0usize;
        // The first decodable occurrence of each type wins, so this scan must pick the same pair
        // `resolve_as_path_source` picked, or the cached merge and a fresh read would disagree.
        let mut p2: Option<&'a [u8]> = None;
        let mut p4: Option<&'a [u8]> = None;

        loop {
            match step_attr(bytes, pos) {
                AttrStep::End => break,
                AttrStep::Truncated {
                    code,
                    declared,
                    available,
                } => {
                    self.warn_truncated_attr_once(code, declared, available);
                    break;
                }
                AttrStep::Attr {
                    code,
                    value_start: val_start,
                    value_end: val_end,
                } => {
                    if code == u8::from(AttrType::AS_PATH) && p2.is_none() {
                        let slice = &bytes[val_start..val_end];
                        if validate_as_path_wire(slice) {
                            p2 = Some(slice);
                        }
                    } else if code == u8::from(AttrType::AS4_PATH) && p4.is_none() {
                        let slice = &bytes[val_start..val_end];
                        if validate_as_path_wire(slice) {
                            p4 = Some(slice);
                        }
                    }
                    pos = val_end;
                }
            }
        }
        (p2.unwrap_or(&[]), p4.unwrap_or(&[]))
    }

    #[inline]
    fn resolve_as_path_source(&self) -> AsPathSource<'a> {
        let cached = self.as_path_slot.get();
        if cached != SLOT_UNSCANNED {
            return match cached {
                SLOT_ABSENT => AsPathSource::Absent,
                SLOT_MERGED => {
                    let (as_path, as4_path) = self.scan_merged_as_paths();
                    AsPathSource::Merged { as_path, as4_path }
                }
                packed => {
                    let start = (packed & 0xFFFF) as usize;
                    let len = ((packed >> 16) & 0xFFFF) as usize;
                    let slice = &self.attr_bytes[start..start + len];
                    if packed & AS4_ONLY_FLAG != 0 {
                        AsPathSource::SingleAs4(slice)
                    } else {
                        AsPathSource::Single(slice)
                    }
                }
            };
        }

        let bytes = self.attr_bytes;
        let mut pos = 0usize;
        let mut as_path_span: Option<(u16, u16)> = None;
        let mut as4_path_span: Option<(u16, u16)> = None;
        let mut aggregator_non_trans = false;
        let mut aggregator_seen = false;
        let mut as4_aggregator_seen = false;

        loop {
            match step_attr(bytes, pos) {
                AttrStep::End => break,
                AttrStep::Truncated {
                    code,
                    declared,
                    available,
                } => {
                    self.warn_truncated_attr_once(code, declared, available);
                    break;
                }
                AttrStep::Attr {
                    code,
                    value_start: val_start,
                    value_end: val_end,
                } => {
                    // A duplicate keeps the first decodable occurrence, which is what
                    // `get_relevant_attributes` and the `Attributes` accessors report. An occurrence
                    // that does not decode leaves the earlier one in place, because the owned path
                    // keeps it as raw bytes and never reaches the value.
                    if code == u8::from(AttrType::AS_PATH) {
                        if as_path_span.is_none()
                            && validate_as_path_wire(&bytes[val_start..val_end])
                        {
                            as_path_span = Some((val_start as u16, (val_end - val_start) as u16));
                        }
                    } else if code == u8::from(AttrType::AS4_PATH)
                        && as4_path_span.is_none()
                        && validate_as_path_wire(&bytes[val_start..val_end])
                    {
                        as4_path_span = Some((val_start as u16, (val_end - val_start) as u16));
                    } else if code == u8::from(AttrType::AGGREGATOR) && !aggregator_seen {
                        // RFC 6793 §4.2.3: the first decodable AGGREGATOR decides
                        // whether AS4_PATH is ignored (non-AS_TRANS) or merged.
                        if let Some(is_as_trans) =
                            aggregator_wire_is_as_trans(&bytes[val_start..val_end])
                        {
                            aggregator_seen = true;
                            if !is_as_trans {
                                aggregator_non_trans = true;
                            }
                        }
                    } else if code == u8::from(AttrType::AS4_AGGREGATOR)
                        && !as4_aggregator_seen
                        && val_end - val_start == 8
                    {
                        as4_aggregator_seen = true;
                    }
                    pos = val_end;
                }
            }
        }

        match (as_path_span, as4_path_span) {
            (None, None) => {
                self.as_path_slot.set(SLOT_ABSENT);
                AsPathSource::Absent
            }
            (Some((s, l)), None) => {
                let packed = (s as u64) | ((l as u64) << 16);
                self.as_path_slot.set(packed);
                AsPathSource::Single(&bytes[s as usize..s as usize + l as usize])
            }
            (None, Some((s, l))) => {
                let packed = (s as u64) | ((l as u64) << 16) | AS4_ONLY_FLAG;
                self.as_path_slot.set(packed);
                AsPathSource::SingleAs4(&bytes[s as usize..s as usize + l as usize])
            }
            (Some((s1, l1)), Some((s2, l2))) => {
                let p1 = &bytes[s1 as usize..s1 as usize + l1 as usize];
                let p2 = &bytes[s2 as usize..s2 as usize + l2 as usize];
                // Per RFC 6793 §4.2.3, when AS_PATH is shorter than AS4_PATH, or a
                // non-AS_TRANS AGGREGATOR is present, AS4_PATH is ignored.
                if wire_route_len(p1) < wire_route_len(p2)
                    || (aggregator_non_trans && as4_aggregator_seen)
                {
                    let packed = (s1 as u64) | ((l1 as u64) << 16);
                    self.as_path_slot.set(packed);
                    AsPathSource::Single(p1)
                } else {
                    self.as_path_slot.set(SLOT_MERGED);
                    AsPathSource::Merged {
                        as_path: p1,
                        as4_path: p2,
                    }
                }
            }
        }
    }

    /// Returns the prefix this element announces, with the ADD-PATH identifier it carried.
    #[inline]
    pub fn prefix(&self) -> NetworkPrefix {
        NetworkPrefix::new(self.prefix, self.path_id)
    }

    /// Returns the IP address of the peer that exported this RIB entry.
    #[inline]
    pub fn peer_ip(&self) -> IpAddr {
        self.peer_ip
    }

    /// Returns the AS number of the peer that exported this RIB entry.
    #[inline]
    pub fn peer_asn(&self) -> Asn {
        self.peer_asn
    }

    /// Returns a zero-allocation borrowed view over the entry's effective `AS_PATH`.
    #[inline]
    pub fn as_path(&self) -> AsPathView<'a> {
        AsPathView {
            source: self.resolve_as_path_source(),
        }
    }

    /// Returns a zero-allocation view over the originating ASNs of the effective `AS_PATH`.
    #[inline]
    pub fn origin_asns(&self) -> AsnsView<'a> {
        match self.resolve_as_path_source() {
            AsPathSource::Absent => AsnsView {
                repr: OriginsRepr::Absent,
            },
            AsPathSource::Single(wire) => single_wire_origins(wire),
            AsPathSource::SingleAs4(wire) => single_as4_wire_origins(wire),
            AsPathSource::Merged { as_path, as4_path } => merged_wire_origins(as_path, as4_path),
        }
    }

    /// Returns a zero-allocation view over the entry's standard, extended, and large communities.
    #[inline]
    pub fn communities(&self) -> CommunitiesView<'a> {
        self.note_truncation();
        CommunitiesView {
            attr_bytes: self.attr_bytes,
        }
    }

    /// Returns the effective next-hop address (`NEXT_HOP`, or `MP_REACH_NLRI`'s global next hop).
    ///
    /// An update's elements read the address their record decoded once. A dump entry decodes
    /// `MP_REACH_NLRI` here, through the owned NLRI parser, which allocates for the copied body and
    /// the prefix list it validates.
    pub fn next_hop(&self) -> Option<IpAddr> {
        // A withdrawal carries no attributes, so it has no next hop on the owned path either.
        if self.elem_type == ElemType::WITHDRAW {
            return None;
        }
        if (self.flags & FLAG_UPDATE) != 0 {
            return self.update_next_hop;
        }
        let bytes = self.attr_bytes;
        let afi = self.afi();
        let safi = self.safi();
        let is_add_path = self.is_add_path();
        let mut pos = 0usize;
        let mut next_hop: Option<IpAddr> = None;
        let mut mp_next_hop: Option<IpAddr> = None;
        // The owned path takes the first `MP_REACH_NLRI` it can decode, even when that one carries
        // no next hop, so a later attribute must not fill the gap.
        let mut seen_mp_reach = false;

        loop {
            match step_attr(bytes, pos) {
                AttrStep::End => break,
                AttrStep::Truncated {
                    code,
                    declared,
                    available,
                } => {
                    self.warn_truncated_attr_once(code, declared, available);
                    break;
                }
                AttrStep::Attr {
                    code,
                    value_start: val_start,
                    value_end: val_end,
                } => {
                    if code == u8::from(AttrType::NEXT_HOP) {
                        let mut val = &bytes[val_start..val_end];
                        if let Ok(addr) = val.read_address(&self.next_hop_afi()) {
                            // The first decodable `NEXT_HOP` wins, as `get_relevant_attributes` and
                            // `Attributes::next_hop` report.
                            if next_hop.is_none() {
                                next_hop = Some(addr);
                            }
                        }
                    } else if code == u8::from(AttrType::MP_REACHABLE_NLRI) {
                        // A body the owned parser rejects becomes raw bytes there and leaves the earlier
                        // value in place, so the earlier next hop stands here too.
                        if let Ok(address) = mp_reach_next_hop(
                            &bytes[val_start..val_end],
                            self.prefix(),
                            afi,
                            safi,
                            is_add_path,
                            (self.flags & FLAG_UPDATE) != 0,
                        ) {
                            if !seen_mp_reach {
                                seen_mp_reach = true;
                                mp_next_hop = address;
                            }
                        }
                    }
                    pos = val_end;
                }
            }
        }

        // RFC 4760 §3: the MP_REACH_NLRI next hop wins when present; NEXT_HOP is the fallback.
        mp_next_hop.or(next_hop)
    }

    /// Returns the Multi-Exit Discriminator (`MULTI_EXIT_DISCRIMINATOR`), matching
    /// [`BgpElem::med`](crate::BgpElem::med) (`Some(0)` on RIB announcements without MED).
    pub fn med(&self) -> Option<u32> {
        if self.elem_type == ElemType::WITHDRAW {
            return None;
        }
        Some(
            self.scan_u32_attr(u8::from(AttrType::MULTI_EXIT_DISCRIMINATOR))
                .unwrap_or(0),
        )
    }

    /// Returns the Local Preference (`LOCAL_PREFERENCE`), matching
    /// [`BgpElem::local_pref`](crate::BgpElem::local_pref) (`Some(0)` on RIB announcements without
    /// `LOCAL_PREFERENCE`).
    pub fn local_pref(&self) -> Option<u32> {
        if self.elem_type == ElemType::WITHDRAW {
            return None;
        }
        Some(
            self.scan_u32_attr(u8::from(AttrType::LOCAL_PREFERENCE))
                .unwrap_or(0),
        )
    }

    /// This entry's attribute block, for the predicates that can decide an entry from bytes.
    pub(crate) fn attrs_bytes(&self) -> &'a [u8] {
        self.attr_bytes
    }

    /// Materialise this entry as an owned [`BgpElem`], for the fields the borrowed accessors do
    /// not expose.
    pub fn to_bgp_elem(&self) -> BgpElem {
        self.note_truncation();
        let bytes = self.attr_bytes;
        let afi = self.afi();
        let safi = self.safi();
        let is_add_path = self.is_add_path();

        let mut origin: Option<Origin> = None;
        let mut atomic = false;
        // AGGREGATOR and AS4_AGGREGATOR are kept apart, because RFC 6793 §4.2.3 makes the pair's
        // answer depend on which of the two types arrived, not on where they sat in the block.
        let mut aggregator: Option<(Asn, BgpIdentifier)> = None;
        let mut as4_aggregator: Option<(Asn, BgpIdentifier)> = None;
        let mut only_to_customer: Option<Asn> = None;
        let mut med: Option<u32> = None;
        let mut local_pref: Option<u32> = None;
        // An update's next hop was decoded once for the whole record.
        let from_update = (self.flags & FLAG_UPDATE) != 0;
        let mut next_hop: Option<IpAddr> = None;
        let mut mp_next_hop: Option<IpAddr> = None;
        let mut seen_mp_reach = false;
        let mut as_path_wire: Option<&[u8]> = None;
        let mut as4_path_wire: Option<&[u8]> = None;
        let mut aggregator_non_trans = false;
        let mut aggregator_seen = false;
        let mut communities: Vec<MetaCommunity> = Vec::new();
        let mut unknown: Vec<AttrRaw> = Vec::new();
        let mut deprecated: Vec<AttrRaw> = Vec::new();

        let mut pos = 0usize;
        loop {
            match step_attr(bytes, pos) {
                AttrStep::End => break,
                AttrStep::Truncated {
                    code,
                    declared,
                    available,
                } => {
                    self.warn_truncated_attr_once(code, declared, available);
                    break;
                }
                AttrStep::Attr {
                    code,
                    value_start: val_start,
                    value_end: val_end,
                } => {
                    let val = &bytes[val_start..val_end];
                    let tlv_start = pos;
                    pos = val_end;

                    if get_deprecated_attr_type(code).is_some() {
                        deprecated.push(AttrRaw {
                            code,
                            bytes: Bytes::copy_from_slice(val),
                        });
                        continue;
                    }

                    if crate::parser::bgp::attributes::is_raw_retained_attr(AttrType::from(code)) {
                        unknown.push(AttrRaw {
                            code,
                            bytes: Bytes::copy_from_slice(val),
                        });
                        continue;
                    }
                    // A known attribute this cannot decode keeps its bytes in `unknown`, which is what the
                    // owned path does with an attribute it falls back to `AttributeValue::Raw`.
                    let mut undecoded = false;
                    match AttrType::from(code) {
                        // A value the owned path cannot parse becomes raw bytes and leaves the earlier
                        // attribute of the same type in place, so keep what is already known here too.
                        // A duplicate that does decode is ignored, exactly as the owned path ignores it.
                        AttrType::ORIGIN => {
                            match val.first().and_then(|value| Origin::try_from(*value).ok()) {
                                Some(decoded) => {
                                    origin.get_or_insert(decoded);
                                }
                                None => undecoded = true,
                            }
                        }
                        AttrType::AS_PATH => {
                            if validate_as_path_wire(val) {
                                if as_path_wire.is_none() {
                                    as_path_wire = Some(val);
                                }
                            } else {
                                undecoded = true;
                            }
                        }
                        AttrType::AS4_PATH => {
                            if validate_as_path_wire(val) {
                                if as4_path_wire.is_none() {
                                    as4_path_wire = Some(val);
                                }
                            } else {
                                undecoded = true;
                            }
                        }
                        AttrType::NEXT_HOP if from_update => {
                            // Decoded once per record above; whether the value is usable is the owned
                            // parser's decision, not a length test here.
                            if crate::parser::bgp::attributes::attr_03_next_hop::parse_next_hop(
                                val, &None,
                            )
                            .is_err()
                            {
                                undecoded = true;
                            }
                        }
                        AttrType::NEXT_HOP => {
                            let mut value = val;
                            match value.read_address(&self.next_hop_afi()) {
                                Ok(address) => {
                                    next_hop.get_or_insert(address);
                                }
                                Err(_) => undecoded = true,
                            }
                        }
                        AttrType::MULTI_EXIT_DISCRIMINATOR => {
                            let mut value = val;
                            match value.read_u32() {
                                Ok(number) => {
                                    med.get_or_insert(number);
                                }
                                Err(_) => undecoded = true,
                            }
                        }
                        AttrType::LOCAL_PREFERENCE => {
                            let mut value = val;
                            match value.read_u32() {
                                Ok(number) => {
                                    local_pref.get_or_insert(number);
                                }
                                Err(_) => undecoded = true,
                            }
                        }
                        AttrType::ATOMIC_AGGREGATE => atomic = true,
                        // ORIGINATOR_ID is exactly one identifier; CLUSTER_LIST is any number of them,
                        // including none, which is what the owned parsers accept.
                        AttrType::ORIGINATOR_ID => {
                            if val.len() != 4 {
                                undecoded = true;
                            }
                        }
                        AttrType::CLUSTER_LIST => {
                            if !val.len().is_multiple_of(4) {
                                undecoded = true;
                            }
                        }
                        // The borrowed path serves only 4-octet-ASN records: TABLE_DUMP_V2 RIB
                        // entries and BGP4MP AS4 updates. In both, AGGREGATOR carries a 4-octet
                        // ASN, so decoding it at 2 octets would warn on every ordinary attribute.
                        AttrType::AGGREGATOR => {
                            if !aggregator_seen {
                                if let Some(is_as_trans) = aggregator_wire_is_as_trans(val) {
                                    aggregator_seen = true;
                                    if !is_as_trans {
                                        aggregator_non_trans = true;
                                    }
                                }
                            }
                            match crate::parser::bgp::attributes::parse_aggregator_slice(
                                bytes::Bytes::copy_from_slice(val),
                                &AsnLength::Bits32,
                            ) {
                                Ok(decoded) => {
                                    aggregator.get_or_insert(decoded);
                                }
                                Err(_) => undecoded = true,
                            }
                        }
                        AttrType::AS4_AGGREGATOR => {
                            if val.len() != 8 {
                                undecoded = true;
                            } else {
                                match crate::parser::bgp::attributes::parse_aggregator_slice(
                                    bytes::Bytes::copy_from_slice(val),
                                    &AsnLength::Bits32,
                                ) {
                                    Ok(decoded) => {
                                        as4_aggregator.get_or_insert(decoded);
                                    }
                                    Err(_) => undecoded = true,
                                }
                            }
                        }
                        // Each community attribute is decoded by the owned parser for that attribute, at the
                        // position it appears, so an unsupported sub-type, a length that is not a whole
                        // element, and the special values all follow the owned rules and the raw bytes of a
                        // malformed one land in `unknown` where the owned path puts them.
                        AttrType::COMMUNITIES
                        | AttrType::EXTENDED_COMMUNITIES
                        | AttrType::IPV6_ADDRESS_SPECIFIC_EXTENDED_COMMUNITIES
                        | AttrType::LARGE_COMMUNITIES => {
                            let input = bytes::Bytes::copy_from_slice(val);
                            let decoded = match AttrType::from(code) {
                        AttrType::COMMUNITIES => {
                            crate::parser::bgp::attributes::parse_communities_attribute(input).map(
                                |value| match value {
                                    crate::models::AttributeValue::Communities(v) => {
                                        communities.extend(v.into_iter().map(MetaCommunity::Plain));
                                        true
                                    }
                                    _ => false,
                                },
                            )
                        }
                        AttrType::EXTENDED_COMMUNITIES => {
                            if val.is_empty() {
                                Ok(false)
                            } else {
                                crate::parser::bgp::attributes::parse_extended_communities_attribute(input)
                                    .map(|value| match value {
                                        crate::models::AttributeValue::ExtendedCommunities(v) => {
                                            communities
                                                .extend(v.into_iter().map(MetaCommunity::Extended));
                                            true
                                        }
                                        _ => false,
                                    })
                            }
                        }
                        AttrType::IPV6_ADDRESS_SPECIFIC_EXTENDED_COMMUNITIES => crate::parser::bgp::attributes::parse_ipv6_extended_communities_attribute(input)
                            .map(|value| match value {
                                crate::models::AttributeValue::Ipv6AddressSpecificExtendedCommunities(v) => {
                                    communities
                                        .extend(v.into_iter().map(MetaCommunity::Ipv6Extended));
                                    true
                                }
                                _ => false,
                            }),
                        _ => crate::parser::bgp::attributes::parse_large_communities_attribute(input)
                            .map(|value| match value {
                                crate::models::AttributeValue::LargeCommunities(v) => {
                                    communities.extend(v.into_iter().map(MetaCommunity::Large));
                                    true
                                }
                                _ => false,
                            }),
                    };
                            if !decoded.unwrap_or(false) {
                                undecoded = true;
                            }
                        }
                        AttrType::ONLY_TO_CUSTOMER => {
                            if val.len() >= 4 {
                                only_to_customer.get_or_insert(Asn::new_32bit(u32::from_be_bytes(
                                    [val[0], val[1], val[2], val[3]],
                                )));
                            } else {
                                undecoded = true;
                            }
                        }
                        AttrType::MP_REACHABLE_NLRI if from_update => {
                            if mp_reach_next_hop(val, self.prefix(), afi, safi, is_add_path, true)
                                .is_err()
                            {
                                undecoded = true;
                            }
                        }
                        AttrType::MP_REACHABLE_NLRI => {
                            match mp_reach_next_hop(
                                val,
                                self.prefix(),
                                afi,
                                safi,
                                is_add_path,
                                false,
                            ) {
                                Ok(address) => {
                                    // The first decodable MP_REACH wins, even when it carries no next
                                    // hop, which is what the owned path does with this attribute.
                                    if !seen_mp_reach {
                                        seen_mp_reach = true;
                                        mp_next_hop = address;
                                    }
                                }
                                Err(()) => undecoded = true,
                            }
                        }
                        // Types the element path keeps as raw bytes, mirroring `get_relevant_attributes`.
                        // A valid traffic-engineering attribute is parsed by the owned path and then
                        // discarded from the element, so only a malformed one is kept raw.
                        AttrType::TRAFFIC_ENGINEERING => {
                            if crate::parser::bgp::attributes::parse_traffic_engineering(
                                bytes::Bytes::copy_from_slice(val),
                            )
                            .is_err()
                            {
                                undecoded = true;
                            }
                        }
                        AttrType::Unknown(_) => unknown.push(AttrRaw {
                            code,
                            bytes: Bytes::copy_from_slice(val),
                        }),
                        // Every remaining typed attribute is decoded by the owned dispatcher: if it comes
                        // back raw there, its bytes belong in `unknown` here too.
                        _ => {
                            // The owned parser is asked about this one attribute with the same context the
                            // record kind gives it: an update carries its own family, a dump entry hands in
                            // the record's prefix.
                            let tlv = &bytes[tlv_start..val_end];
                            let own_prefix = [self.prefix()];
                            let parsed = if from_update {
                                // Mirror the owned UPDATE path: the family hint lets
                                // RFC 9012 Tunnel Encapsulation validate its endpoint
                                // rule on IPv4 unicast and MP_REACH families; use the
                                // UPDATE's first MP_REACH (or classic 1/1) for every
                                // element so classic and MP elements agree.
                                let family = crate::parser::bgp::attributes::peek_update_family(
                                    bytes,
                                    (self.flags & FLAG_CLASSIC_ANNOUNCED) != 0,
                                );
                                crate::parser::bgp::attributes::parse_attributes_for_update(
                                    bytes::Bytes::copy_from_slice(tlv),
                                    &AsnLength::Bits32,
                                    is_add_path,
                                    family,
                                )
                            } else {
                                crate::parser::bgp::attributes::parse_attributes(
                                    bytes::Bytes::copy_from_slice(tlv),
                                    &AsnLength::Bits32,
                                    is_add_path,
                                    Some(afi),
                                    Some(safi),
                                    Some(&own_prefix[..]),
                                )
                            };
                            let raw = match parsed {
                                Ok(attributes) => attributes.inner.iter().any(|attribute| {
                                    matches!(
                                        attribute.value,
                                        crate::models::AttributeValue::Raw(_)
                                            | crate::models::AttributeValue::Unknown(_)
                                    )
                                }),
                                Err(_) => true,
                            };
                            if raw {
                                undecoded = true;
                            }
                        }
                    }
                    if undecoded {
                        unknown.push(AttrRaw {
                            code,
                            bytes: Bytes::copy_from_slice(val),
                        });
                    }
                }
            }
        }

        // RFC 6793 §4.2.3: a 4-octet aggregating AS is sent as AS_TRANS in AGGREGATOR with the real
        // value in AS4_AGGREGATOR. Both element paths and `Attributes::aggregator` use this rule, so
        // the answer does not depend on the order the two attributes arrived in.
        let aggregator = crate::models::select_aggregator(aggregator, as4_aggregator);

        // RFC 6793 §4.2.3: when AS_PATH is shorter than AS4_PATH, AS4_PATH is ignored.
        let source = match (as_path_wire, as4_path_wire) {
            (None, None) => AsPathSource::Absent,
            (Some(path), None) => AsPathSource::Single(path),
            (None, Some(path)) => AsPathSource::SingleAs4(path),
            (Some(path), Some(as4_path)) => {
                // RFC 6793 §4.2.3's AGGREGATOR suppression needs both
                // AGGREGATOR and AS4_AGGREGATOR to be present.
                let aggregator_suppresses = aggregator_non_trans && as4_aggregator.is_some();
                if wire_route_len(path) < wire_route_len(as4_path) || aggregator_suppresses {
                    AsPathSource::Single(path)
                } else {
                    AsPathSource::Merged {
                        as_path: path,
                        as4_path,
                    }
                }
            }
        };
        let as_path = AsPathView { source }.to_as_path();
        let origin_asns = match source {
            AsPathSource::Absent => None,
            AsPathSource::Single(wire) => Some(single_wire_origins(wire).to_vec()),
            AsPathSource::SingleAs4(wire) => Some(single_as4_wire_origins(wire).to_vec()),
            AsPathSource::Merged { as_path, as4_path } => {
                Some(merged_wire_origins(as_path, as4_path).to_vec())
            }
        };

        let is_withdrawal = self.elem_type() == ElemType::WITHDRAW;
        BgpElem {
            timestamp: self.timestamp(),
            elem_type: self.elem_type(),
            peer_ip: self.peer_ip,
            peer_asn: self.peer_asn,
            peer_bgp_id: self.peer_bgp_id,
            prefix: NetworkPrefix {
                prefix: self.prefix,
                path_id: self.path_id,
            },
            // A withdrawal carries no attributes, so it has no next hop on either path.
            next_hop: if is_withdrawal {
                None
            } else if from_update {
                self.update_next_hop
            } else {
                mp_next_hop.or(next_hop)
            },
            as_path,
            origin,
            origin_asns,
            // A withdrawal carries no attributes, so the owned path leaves these unset; every other
            // case keeps the `Some(0)` default the owned path applies too.
            local_pref: (!is_withdrawal).then(|| local_pref.unwrap_or(0)),
            med: (!is_withdrawal).then(|| med.unwrap_or(0)),
            communities: (!communities.is_empty()).then_some(communities),
            atomic,
            aggr_asn: aggregator.map(|value| value.0),
            aggr_ip: aggregator.map(|value| value.1),
            only_to_customer,
            unknown: (!unknown.is_empty()).then_some(unknown),
            deprecated: (!deprecated.is_empty()).then_some(deprecated),
        }
    }

    /// Returns this element's Unix timestamp as seconds (`f64`): the entry's originated time for
    /// a dump, the record's time for an update.
    #[inline]
    pub fn timestamp(&self) -> f64 {
        self.timestamp
    }

    /// Returns whether this element is an announcement or a withdrawal.
    #[inline]
    pub fn elem_type(&self) -> ElemType {
        self.elem_type
    }

    fn scan_u32_attr(&self, target_code: u8) -> Option<u32> {
        let bytes = self.attr_bytes;
        let mut pos = 0usize;
        let mut found = None;

        loop {
            match step_attr(bytes, pos) {
                AttrStep::End => break,
                AttrStep::Truncated {
                    code,
                    declared,
                    available,
                } => {
                    self.warn_truncated_attr_once(code, declared, available);
                    break;
                }
                AttrStep::Attr {
                    code,
                    value_start: val_start,
                    value_end: val_end,
                } => {
                    // The first decodable occurrence wins, as `get_relevant_attributes` and
                    // `Attributes::multi_exit_discriminator` report; a shorter later value leaves the
                    // earlier one in place, because the owned path keeps that one as raw bytes.
                    if code == target_code && found.is_none() && val_end - val_start >= 4 {
                        found = Some(u32::from_be_bytes([
                            bytes[val_start],
                            bytes[val_start + 1],
                            bytes[val_start + 2],
                            bytes[val_start + 3],
                        ]));
                    }
                    pos = val_end;
                }
            }
        }
        found
    }
}
