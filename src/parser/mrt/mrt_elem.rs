//! This module handles converting MRT records into individual per-prefix BGP elements.
//!
//! Each MRT record may contain reachability information for multiple prefixes. This module breaks
//! down MRT records into corresponding BGP elements, and thus allowing users to more conveniently
//! process BGP information on a per-prefix basis.
use crate::models::*;
use crate::ParserError;
use crate::ParserError::ParseError;
use log::error;
use std::fmt::{Display, Formatter};
use std::net::{IpAddr, Ipv4Addr};

#[derive(Default, Debug, Clone)]
pub struct Elementor {
    pub peer_table: Option<PeerIndexTable>,
}

/// Error returned by [`Elementor::record_to_elems_iter`].
#[derive(Debug)]
pub enum ElemError {
    /// The record contains a [`PeerIndexTable`]. The contained table can be
    /// passed to [`Elementor::with_peer_table`] to create an initialized elementor.
    UnexpectedPeerIndexTable(Box<PeerIndexTable>),
    /// A peer table is required for processing TableDumpV2 RIB entries,
    /// but none has been set on this elementor.
    MissingPeerTable,
    /// The record contains a [`RibGenericEntries`] which is not yet supported.
    UnsupportedRibGeneric,
}

impl Display for ElemError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            ElemError::UnexpectedPeerIndexTable(_) => {
                write!(f, "unexpected PeerIndexTable record")
            }
            ElemError::MissingPeerTable => {
                write!(
                    f,
                    "peer table not set; call set_peer_table or use with_peer_table first"
                )
            }
            ElemError::UnsupportedRibGeneric => {
                write!(f, "RibGenericEntries not yet supported")
            }
        }
    }
}

impl std::error::Error for ElemError {}

/// The attribute values an elem is built from, taken out of an [`Attributes`] set.
struct RelevantAttributes {
    as_path: Option<AsPath>,
    as4_path: Option<AsPath>,
    origin: Option<Origin>,
    /// The effective next hop for MP_REACH_NLRI: its own next hop when present, else NEXT_HOP.
    next_hop: Option<IpAddr>,
    /// The NEXT_HOP attribute alone; classic NLRI prefers it and falls back to `next_hop` when absent.
    next_hop_attribute: Option<IpAddr>,
    local_pref: Option<u32>,
    med: Option<u32>,
    communities: Option<Vec<MetaCommunity>>,
    atomic: bool,
    aggregator: Option<(Asn, BgpIdentifier)>,
    announced_prefixes: Vec<NetworkPrefix>,
    withdrawn_prefixes: Vec<NetworkPrefix>,
    only_to_customer: Option<Asn>,
    unknown: Option<Vec<AttrRaw>>,
    deprecated: Option<Vec<AttrRaw>>,
}

impl RelevantAttributes {
    /// The effective AS path: AS_PATH merged with AS4_PATH when both are present (RFC 6793).
    fn path(&mut self) -> Option<AsPath> {
        match (self.as_path.take(), self.as4_path.take()) {
            (None, None) => None,
            (Some(v), None) => Some(v),
            (None, Some(v)) => Some(v),
            (Some(v1), Some(v2)) => Some(AsPath::merge_aspath_as4path(&v1, &v2)),
        }
    }
}

/// Take the values an elem needs out of `attributes`.
///
/// The values are moved out of the attribute list in place rather than by consuming it, which
/// avoids copying every (large) [`AttributeValue`] once more on the way through.
fn get_relevant_attributes(mut attributes: Attributes) -> RelevantAttributes {
    // The AGGREGATOR/AS4_AGGREGATOR pair needs the RFC 6793 rule, and the same rule decides what
    // `Attributes::aggregator` reports, so take it from there instead of re-deriving it here.
    // Most updates carry neither attribute, and `aggregator()` walks the whole list, so check the
    // attribute mask first; the result is the same either way, since a record without either
    // attribute has no aggregator to report.
    let aggregator = if attributes.has_attr(AttrType::AGGREGATOR)
        || attributes.has_attr(AttrType::AS4_AGGREGATOR)
    {
        attributes.aggregator()
    } else {
        None
    };
    let mut as_path = None;
    let mut as4_path = None;
    let mut origin = None;
    let mut next_hop = None;
    let mut local_pref = None;
    let mut med = None;
    let mut atomic = false;
    let mut announced_prefixes = Vec::new();
    let mut announced_next_hop = None;
    let mut withdrawn_prefixes = Vec::new();
    let mut seen_mp_reach = false;
    let mut seen_mp_unreach = false;
    let mut otc = None;
    let mut unknown = vec![];
    let mut deprecated = vec![];

    let mut communities_vec: Vec<MetaCommunity> = vec![];

    let take_raw = |t: &mut AttrRaw| AttrRaw {
        code: t.code,
        bytes: std::mem::take(&mut t.bytes),
    };

    for attr in attributes.inner.iter_mut() {
        match &mut attr.value {
            // A duplicate attribute keeps the first occurrence, which is what the accessors on
            // `Attributes` report. RFC 4271 forbids duplicates; the parser warns about them, and
            // every element path must answer with the same copy.
            AttributeValue::Origin(v) => {
                origin.get_or_insert(*v);
            }
            AttributeValue::AsPath(path) => {
                if as_path.is_none() {
                    as_path = Some(std::mem::take(path));
                }
            }
            AttributeValue::As4Path(path) => {
                if as4_path.is_none() {
                    as4_path = Some(std::mem::take(path));
                }
            }
            AttributeValue::NextHop(v) => {
                next_hop.get_or_insert(*v);
            }
            AttributeValue::MultiExitDiscriminator(v) => {
                med.get_or_insert(*v);
            }
            AttributeValue::LocalPreference(v) => {
                local_pref.get_or_insert(*v);
            }
            AttributeValue::AtomicAggregate => atomic = true,
            AttributeValue::Communities(v) => {
                communities_vec.extend(v.drain(..).map(MetaCommunity::Plain))
            }
            AttributeValue::ExtendedCommunities(v) => {
                communities_vec.extend(v.drain(..).map(MetaCommunity::Extended))
            }
            AttributeValue::Ipv6AddressSpecificExtendedCommunities(v) => {
                communities_vec.extend(v.drain(..).map(MetaCommunity::Ipv6Extended))
            }
            AttributeValue::LargeCommunities(v) => {
                communities_vec.extend(v.drain(..).map(MetaCommunity::Large))
            }
            // Resolved above through `Attributes::aggregator()`.
            AttributeValue::Aggregator { .. } | AttributeValue::As4Aggregator { .. } => {}
            AttributeValue::MpReachNlri(nlri) => {
                if !seen_mp_reach {
                    seen_mp_reach = true;
                    announced_prefixes = std::mem::take(&mut nlri.prefixes);
                    announced_next_hop = nlri.next_hop.as_ref().map(NextHopAddress::global_addr);
                }
            }
            AttributeValue::MpUnreachNlri(nlri) => {
                if !seen_mp_unreach {
                    seen_mp_unreach = true;
                    withdrawn_prefixes = std::mem::take(&mut nlri.prefixes);
                }
            }
            AttributeValue::OnlyToCustomer(o) => {
                otc.get_or_insert(*o);
            }

            AttributeValue::Unknown(t) | AttributeValue::Raw(t) => {
                unknown.push(take_raw(t));
            }
            AttributeValue::Deprecated(t) => {
                deprecated.push(take_raw(t));
            }

            AttributeValue::OriginatorId(_)
            | AttributeValue::Clusters(_)
            | AttributeValue::Development(_)
            | AttributeValue::LinkState(_)
            | AttributeValue::TunnelEncapsulation(_)
            | AttributeValue::TrafficEngineering(_)
            | AttributeValue::Aigp(_)
            | AttributeValue::DomainPath(_)
            | AttributeValue::Nhc(_)
            | AttributeValue::BfdDiscriminator(_)
            | AttributeValue::BgpPrefixSid(_)
            | AttributeValue::Bier(_)
            | AttributeValue::Sfp(_)
            | AttributeValue::AttrSet(_) => {}
        };
    }

    let communities = match !communities_vec.is_empty() {
        true => Some(communities_vec),
        false => None,
    };

    RelevantAttributes {
        as_path,
        as4_path,
        origin,
        // RFC 4760 §3: an UPDATE whose reachability is carried in MP_REACH_NLRI ignores a
        // NEXT_HOP attribute for those destinations, so its next hop wins when present.
        next_hop: announced_next_hop.or(next_hop),
        next_hop_attribute: next_hop,
        // Elements keep the historical default of 0 when the attribute is absent.
        local_pref: local_pref.or(Some(0)),
        med: med.or(Some(0)),
        communities,
        atomic,
        aggregator,
        announced_prefixes,
        withdrawn_prefixes,
        only_to_customer: otc,
        unknown: if unknown.is_empty() {
            None
        } else {
            Some(unknown)
        },
        deprecated: if deprecated.is_empty() {
            None
        } else {
            Some(deprecated)
        },
    }
}

fn rib_entry_to_elem(prefix: NetworkPrefix, peer: &Peer, entry: RibEntry) -> BgpElem {
    let mut attrs = get_relevant_attributes(entry.attributes);
    let path = attrs.path();

    let origin_asns = path
        .as_ref()
        .map(|as_path| as_path.iter_origins().collect());

    BgpElem {
        timestamp: entry.originated_time as f64,
        elem_type: ElemType::ANNOUNCE,
        peer_ip: peer.peer_ip,
        peer_asn: peer.peer_asn,
        peer_bgp_id: Some(peer.peer_bgp_id),
        prefix,
        next_hop: attrs.next_hop,
        as_path: path,
        origin: attrs.origin,
        origin_asns,
        local_pref: attrs.local_pref,
        med: attrs.med,
        communities: attrs.communities,
        atomic: attrs.atomic,
        aggr_asn: attrs.aggregator.map(|v| v.0),
        aggr_ip: attrs.aggregator.map(|v| v.1),
        only_to_customer: attrs.only_to_customer,
        unknown: attrs.unknown,
        deprecated: attrs.deprecated,
    }
}

/// Iterator over [`BgpElem`]s produced from a single [`MrtRecord`],
/// without requiring a mutable reference to the [`Elementor`].
///
/// This avoids allocating a `Vec` for the common RIB table dump case
/// by lazily converting each [`RibEntry`] into a [`BgpElem`] on demand.
pub enum RecordElemIter<'a> {
    #[doc(hidden)]
    Empty,
    #[doc(hidden)]
    TableDump(Option<BgpElem>),
    #[doc(hidden)]
    TableDumpBatch(std::vec::IntoIter<TableDumpMessage>),
    #[doc(hidden)]
    RibAfi {
        peer_table: &'a PeerIndexTable,
        prefix: NetworkPrefix,
        entries: std::vec::IntoIter<RibEntry>,
    },
    #[doc(hidden)]
    Bgp4Mp(BgpUpdateElemIter),
}

/// Convert the next RIB entry into an elem.
///
/// An entry naming a peer the table does not have is skipped, not treated as the end of the
/// record: the remaining entries of that prefix are still servable, and the route iterator
/// (`bgp -m routes`) already skips such an entry instead of dropping the prefix.
fn next_rib_elem(
    peer_table: &PeerIndexTable,
    prefix: NetworkPrefix,
    entries: &mut std::vec::IntoIter<RibEntry>,
) -> Option<BgpElem> {
    loop {
        let entry = entries.next()?;
        let pid = entry.peer_index;
        match peer_table.get_peer_by_id(&pid) {
            Some(peer) => return Some(rib_entry_to_elem(prefix, peer, entry)),
            None => {
                error!("peer ID {} not found in peer_index table", pid);
            }
        }
    }
}

/// The elems a record has yet to yield, without a borrow of the peer table.
///
/// This is [`RecordElemIter`] with the peer table passed to each
/// [`next_elem`](PendingElems::next_elem) call instead of held, so an iterator that owns an
/// [`Elementor`] can keep one next to it and stream elems instead of collecting them.
pub(crate) enum PendingElems {
    Empty,
    TableDump(Option<BgpElem>),
    TableDumpBatch(std::vec::IntoIter<TableDumpMessage>),
    RibAfi {
        prefix: NetworkPrefix,
        entries: std::vec::IntoIter<RibEntry>,
    },
    Bgp4Mp(BgpUpdateElemIter),
}

impl PendingElems {
    /// The next elem, given the peer table of the [`Elementor`] that produced these elems.
    pub(crate) fn next_elem(&mut self, peer_table: Option<&PeerIndexTable>) -> Option<BgpElem> {
        match self {
            PendingElems::Empty => None,
            PendingElems::TableDump(elem) => elem.take(),
            PendingElems::TableDumpBatch(entries) => entries.next().map(table_dump_to_elem),
            PendingElems::Bgp4Mp(iter) => iter.next(),
            PendingElems::RibAfi { prefix, entries } => {
                // a RIB record only becomes pending while a peer table is set
                peer_table.and_then(|table| next_rib_elem(table, *prefix, entries))
            }
        }
    }
}

impl Iterator for RecordElemIter<'_> {
    type Item = BgpElem;

    fn next(&mut self) -> Option<BgpElem> {
        match self {
            RecordElemIter::Empty => None,
            RecordElemIter::TableDump(elem) => elem.take(),
            RecordElemIter::TableDumpBatch(entries) => entries.next().map(table_dump_to_elem),
            RecordElemIter::Bgp4Mp(iter) => iter.next(),
            RecordElemIter::RibAfi {
                peer_table,
                prefix,
                entries,
            } => next_rib_elem(peer_table, *prefix, entries),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            RecordElemIter::Empty => (0, Some(0)),
            RecordElemIter::TableDump(elem) => {
                let n = elem.is_some() as usize;
                (n, Some(n))
            }
            RecordElemIter::TableDumpBatch(entries) => {
                let len = entries.len();
                (len, Some(len))
            }
            RecordElemIter::Bgp4Mp(iter) => iter.size_hint(),
            RecordElemIter::RibAfi {
                peer_table,
                entries,
                ..
            } => {
                // An entry whose peer index is absent from the peer table is skipped. Count the
                // entries that will actually be served so the lower bound stays honest.
                let served = entries
                    .as_slice()
                    .iter()
                    .filter(|entry| peer_table.get_peer_by_id(&entry.peer_index).is_some())
                    .count();
                (served, Some(entries.len()))
            }
        }
    }
}

/// Iterator over [`BgpElem`]s produced from a [`BgpUpdateMessage`],
/// avoiding allocation by lazily yielding elements from announced and
/// withdrawn prefixes in two phases.
pub struct BgpUpdateElemIter {
    timestamp: f64,
    peer_ip: IpAddr,
    peer_asn: Asn,
    peer_bgp_id: Option<BgpIdentifier>,
    only_to_customer: Option<Asn>,
    // Announce-specific shared attributes
    path: Option<AsPath>,
    origin_asns: Option<Vec<Asn>>,
    origin: Option<Origin>,
    next_hop: Option<IpAddr>,
    classic_next_hop: Option<IpAddr>,
    classic_announced_left: usize,
    local_pref: Option<u32>,
    med: Option<u32>,
    communities: Option<Vec<MetaCommunity>>,
    atomic: bool,
    aggr_asn: Option<Asn>,
    aggr_ip: Option<BgpIdentifier>,
    unknown: Option<Vec<AttrRaw>>,
    deprecated: Option<Vec<AttrRaw>>,
    // Prefix iterators (two chained sources each)
    announced:
        std::iter::Chain<std::vec::IntoIter<NetworkPrefix>, std::vec::IntoIter<NetworkPrefix>>,
    withdrawn:
        std::iter::Chain<std::vec::IntoIter<NetworkPrefix>, std::vec::IntoIter<NetworkPrefix>>,
    in_withdrawn_phase: bool,
}

impl Iterator for BgpUpdateElemIter {
    type Item = BgpElem;

    fn next(&mut self) -> Option<BgpElem> {
        if !self.in_withdrawn_phase {
            if let Some(prefix) = self.announced.next() {
                // The chain yields the classic NLRI first and the MP_REACH_NLRI prefixes after;
                // each source keeps its own next hop (RFC 4760 §3).
                let next_hop = if self.classic_announced_left > 0 {
                    self.classic_announced_left -= 1;
                    self.classic_next_hop
                } else {
                    self.next_hop
                };
                // The shared attributes are only used for announcements, so the last one can
                // take them instead of cloning, which saves every clone for a single-prefix UPDATE.
                let last = self.announced.size_hint().1 == Some(0);
                let (as_path, origin_asns, communities, unknown, deprecated) = if last {
                    (
                        self.path.take(),
                        self.origin_asns.take(),
                        self.communities.take(),
                        self.unknown.take(),
                        self.deprecated.take(),
                    )
                } else {
                    (
                        self.path.clone(),
                        self.origin_asns.clone(),
                        self.communities.clone(),
                        self.unknown.clone(),
                        self.deprecated.clone(),
                    )
                };
                return Some(BgpElem {
                    timestamp: self.timestamp,
                    elem_type: ElemType::ANNOUNCE,
                    peer_ip: self.peer_ip,
                    peer_asn: self.peer_asn,
                    peer_bgp_id: self.peer_bgp_id,
                    prefix,
                    next_hop,
                    as_path,
                    origin: self.origin,
                    origin_asns,
                    local_pref: self.local_pref,
                    med: self.med,
                    communities,
                    atomic: self.atomic,
                    aggr_asn: self.aggr_asn,
                    aggr_ip: self.aggr_ip,
                    only_to_customer: self.only_to_customer,
                    unknown,
                    deprecated,
                });
            }
            self.in_withdrawn_phase = true;
        }

        self.withdrawn.next().map(|prefix| BgpElem {
            timestamp: self.timestamp,
            elem_type: ElemType::WITHDRAW,
            peer_ip: self.peer_ip,
            peer_asn: self.peer_asn,
            peer_bgp_id: self.peer_bgp_id,
            prefix,
            next_hop: None,
            as_path: None,
            origin: None,
            origin_asns: None,
            local_pref: None,
            med: None,
            communities: None,
            atomic: false,
            aggr_asn: None,
            aggr_ip: None,
            only_to_customer: None,
            unknown: None,
            deprecated: None,
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let (ann_lo, ann_hi) = if self.in_withdrawn_phase {
            (0, Some(0))
        } else {
            self.announced.size_hint()
        };
        let (wd_lo, wd_hi) = self.withdrawn.size_hint();
        (ann_lo + wd_lo, ann_hi.and_then(|a| wd_hi.map(|w| a + w)))
    }
}

impl Elementor {
    pub fn new() -> Elementor {
        Self::default()
    }

    /// Sets the peer index table for the elementor.
    ///
    /// This method takes an MRT record and extracts the peer index table from it if the record contains one.
    /// The peer index table is required for processing TableDumpV2 records, as it contains the mapping between
    /// peer indices and their corresponding IP addresses and ASNs.
    ///
    /// # Arguments
    ///
    /// * `record` - An MRT record that should contain a peer index table
    ///
    /// # Returns
    ///
    /// * `Ok(())` - If the peer table was successfully extracted and set
    /// * `Err(ParserError)` - If the record does not contain a peer index table
    ///
    /// # Example
    ///
    /// ```no_run
    /// use bgpkit_parser::{BgpkitParser, Elementor};
    ///
    /// let mut parser = BgpkitParser::new("rib.dump.bz2").unwrap();
    /// let mut elementor = Elementor::new();
    ///
    /// // Get the first record which should be the peer index table
    /// if let Ok(record) = parser.next_record() {
    ///     elementor.set_peer_table(record).unwrap();
    /// }
    /// ```
    pub fn set_peer_table(&mut self, record: MrtRecord) -> Result<(), ParserError> {
        if let MrtMessage::TableDumpV2Message(TableDumpV2Message::PeerIndexTable(p)) =
            record.message
        {
            self.peer_table = Some(p);
            Ok(())
        } else {
            Err(ParseError("peer_table is not a PeerIndexTable".to_string()))
        }
    }

    /// Creates an [`Elementor`] with the given [`PeerIndexTable`] already set.
    pub fn with_peer_table(peer_table: PeerIndexTable) -> Elementor {
        Elementor {
            peer_table: Some(peer_table),
        }
    }

    /// Convert a [`MrtRecord`] into an iterator of [`BgpElem`]s without
    /// requiring `&mut self`.
    ///
    /// Unlike [`record_to_elems`](Elementor::record_to_elems), this method:
    /// - Takes `&self` instead of `&mut self`, since the peer table must
    ///   already be set via [`set_peer_table`](Elementor::set_peer_table) or
    ///   [`with_peer_table`](Elementor::with_peer_table).
    /// - Returns an error if the record contains a [`PeerIndexTable`] (which
    ///   would require mutation).
    /// - Returns a lazy [`RecordElemIter`] instead of collecting into a `Vec`,
    ///   avoiding allocation for the common RIB table dump case.
    ///
    /// # Errors
    ///
    /// - [`ElemError::UnexpectedPeerIndexTable`] if the record is a PeerIndexTable message.
    /// - [`ElemError::MissingPeerTable`] if the record requires a peer table but none is set.
    pub fn record_to_elems_iter(&self, record: MrtRecord) -> Result<RecordElemIter<'_>, ElemError> {
        Ok(match self.pending_elems(record)? {
            PendingElems::Empty => RecordElemIter::Empty,
            PendingElems::TableDump(elem) => RecordElemIter::TableDump(elem),
            PendingElems::TableDumpBatch(entries) => RecordElemIter::TableDumpBatch(entries),
            PendingElems::RibAfi {
                prefix, entries, ..
            } => RecordElemIter::RibAfi {
                peer_table: self
                    .peer_table
                    .as_ref()
                    .ok_or(ElemError::MissingPeerTable)?,
                prefix,
                entries,
            },
            PendingElems::Bgp4Mp(iter) => RecordElemIter::Bgp4Mp(iter),
        })
    }

    /// The elems of `record`, for [`record_to_elems_iter`](Elementor::record_to_elems_iter) and
    /// [`ingest`](Elementor::ingest).
    fn pending_elems(&self, record: MrtRecord) -> Result<PendingElems, ElemError> {
        let timestamp = {
            let t = record.common_header.timestamp;
            if let Some(micro) = &record.common_header.microsecond_timestamp {
                let m = (*micro as f64) / 1000000.0;
                t as f64 + m
            } else {
                f64::from(t)
            }
        };

        match record.message {
            MrtMessage::TableDumpMessage(msg) => {
                Ok(PendingElems::TableDump(Some(table_dump_to_elem(msg))))
            }
            MrtMessage::TableDumpMessageBatch(messages) => {
                Ok(PendingElems::TableDumpBatch(messages.into_iter()))
            }

            MrtMessage::TableDumpV2Message(msg) => match msg {
                TableDumpV2Message::PeerIndexTable(p) => {
                    Err(ElemError::UnexpectedPeerIndexTable(Box::new(p)))
                }
                TableDumpV2Message::RibAfi(t) => {
                    if self.peer_table.is_none() {
                        return Err(ElemError::MissingPeerTable);
                    }
                    Ok(PendingElems::RibAfi {
                        prefix: t.prefix,
                        entries: t.rib_entries.into_iter(),
                    })
                }
                TableDumpV2Message::RibGeneric(_) => Err(ElemError::UnsupportedRibGeneric),
                TableDumpV2Message::GeoPeerTable(_) => Ok(PendingElems::Empty),
            },

            MrtMessage::Bgp4Mp(msg) => match msg {
                Bgp4MpEnum::StateChange(_) => Ok(PendingElems::Empty),
                Bgp4MpEnum::Message(v) => {
                    match Elementor::bgp_to_elems_iter(
                        v.bgp_message,
                        timestamp,
                        &v.peer_ip,
                        &v.peer_asn,
                    ) {
                        Some(iter) => Ok(PendingElems::Bgp4Mp(iter)),
                        None => Ok(PendingElems::Empty),
                    }
                }
            },
            MrtMessage::LegacyBgp(msg) => match msg {
                LegacyBgp::StateChange(_) => Ok(PendingElems::Empty),
                LegacyBgp::Message(message) => match Elementor::bgp_to_elems_iter(
                    message.bgp_message,
                    timestamp,
                    &message.peer_ip,
                    &message.peer_asn,
                ) {
                    Some(iter) => Ok(PendingElems::Bgp4Mp(iter)),
                    None => Ok(PendingElems::Empty),
                },
            },
        }
    }

    /// Take in a record the way [`record_to_elems`](Elementor::record_to_elems) does, returning
    /// its elems for lazy draining with [`PendingElems::next_elem`] instead of a `Vec`.
    ///
    /// A [`PeerIndexTable`] record sets the peer table; errors are logged.
    pub(crate) fn ingest(&mut self, record: MrtRecord) -> PendingElems {
        match record.message {
            MrtMessage::TableDumpV2Message(TableDumpV2Message::PeerIndexTable(_)) => {
                if let Err(e) = self.set_peer_table(record) {
                    error!("{}", e);
                }
                PendingElems::Empty
            }
            _ => self.pending_elems(record).unwrap_or_else(|e| {
                error!("{}", e);
                PendingElems::Empty
            }),
        }
    }

    /// Convert a [BgpMessage] to a vector of [BgpElem]s.
    ///
    /// A [BgpMessage] may include `Update`, `Open`, `Notification` or `KeepAlive` messages,
    /// and only `Update` message contains [BgpElem]s.
    pub fn bgp_to_elems(
        msg: BgpMessage,
        timestamp: f64,
        peer_ip: &IpAddr,
        peer_asn: &Asn,
    ) -> Vec<BgpElem> {
        Elementor::bgp_to_elems_iter(msg, timestamp, peer_ip, peer_asn)
            .map(|iter| iter.collect())
            .unwrap_or_default()
    }

    /// Convert a [BgpMessage] into an iterator of [BgpElem]s.
    ///
    /// Returns `None` for non-Update messages (Open, Notification, KeepAlive, RouteRefresh).
    pub fn bgp_to_elems_iter(
        msg: BgpMessage,
        timestamp: f64,
        peer_ip: &IpAddr,
        peer_asn: &Asn,
    ) -> Option<BgpUpdateElemIter> {
        match msg {
            BgpMessage::Update(msg) => Some(Elementor::bgp_update_to_elems_iter(
                msg, timestamp, peer_ip, peer_asn,
            )),
            BgpMessage::Open(_)
            | BgpMessage::Notification(_)
            | BgpMessage::KeepAlive
            | BgpMessage::RouteRefresh(_) => None,
        }
    }

    /// Convert a [BgpUpdateMessage] to a vector of [BgpElem]s.
    pub fn bgp_update_to_elems(
        msg: BgpUpdateMessage,
        timestamp: f64,
        peer_ip: &IpAddr,
        peer_asn: &Asn,
    ) -> Vec<BgpElem> {
        Elementor::bgp_update_to_elems_iter(msg, timestamp, peer_ip, peer_asn).collect()
    }

    /// Convert a [BgpUpdateMessage] into a [`BgpUpdateElemIter`] that lazily
    /// yields [BgpElem]s without allocating a `Vec`.
    ///
    /// Announcements come first, then withdrawals. A prefix the message lists in both WITHDRAWN
    /// ROUTES and NLRI yields only its announcement: RFC 4271 §4.3 has a receiver treat such a
    /// message as though the withdrawn list did not contain the prefix. The message itself keeps
    /// both lists as sent.
    pub fn bgp_update_to_elems_iter(
        mut msg: BgpUpdateMessage,
        timestamp: f64,
        peer_ip: &IpAddr,
        peer_asn: &Asn,
    ) -> BgpUpdateElemIter {
        crate::parser::utils::drop_reannounced_withdrawals(
            &mut msg.withdrawn_prefixes,
            &msg.announced_prefixes,
        );
        let mut attrs = get_relevant_attributes(msg.attributes);
        let path = attrs.path();

        let origin_asns = path
            .as_ref()
            .map(|as_path| as_path.iter_origins().collect());

        // `announced` yields the classic IPv4 NLRI before the MP_REACH_NLRI prefixes. Classic
        // prefixes keep the NEXT_HOP attribute when it is present; MP_REACH prefixes use the
        // attribute's own next hop; each falls back to the other when its own is absent.
        let classic_announced_left = msg.announced_prefixes.len();
        let classic_next_hop = attrs.next_hop_attribute.or(attrs.next_hop);

        BgpUpdateElemIter {
            timestamp,
            peer_ip: *peer_ip,
            peer_asn: *peer_asn,
            peer_bgp_id: None,
            only_to_customer: attrs.only_to_customer,
            path,
            origin_asns,
            origin: attrs.origin,
            next_hop: attrs.next_hop,
            classic_next_hop,
            classic_announced_left,
            local_pref: attrs.local_pref,
            med: attrs.med,
            communities: attrs.communities,
            atomic: attrs.atomic,
            aggr_asn: attrs.aggregator.map(|v| v.0),
            aggr_ip: attrs.aggregator.map(|v| v.1),
            unknown: attrs.unknown,
            deprecated: attrs.deprecated,
            announced: msg
                .announced_prefixes
                .into_iter()
                .chain(attrs.announced_prefixes),
            withdrawn: msg
                .withdrawn_prefixes
                .into_iter()
                .chain(attrs.withdrawn_prefixes),
            in_withdrawn_phase: false,
        }
    }

    /// Convert a [MrtRecord] to a vector of [BgpElem]s.
    ///
    /// If the record is a [`PeerIndexTable`], it is consumed to set the internal
    /// peer table. Errors are logged.
    ///
    /// For a non-mutating, lazy alternative, see
    /// [`record_to_elems_iter`](Elementor::record_to_elems_iter).
    pub fn record_to_elems(&mut self, record: MrtRecord) -> Vec<BgpElem> {
        match record.message {
            MrtMessage::TableDumpV2Message(TableDumpV2Message::PeerIndexTable(_)) => {
                if let Err(e) = self.set_peer_table(record) {
                    error!("{}", e);
                }
                vec![]
            }
            _ => match self.record_to_elems_iter(record) {
                Ok(iter) => iter.collect(),
                Err(e) => {
                    error!("{}", e);
                    vec![]
                }
            },
        }
    }
}

fn table_dump_to_elem(msg: TableDumpMessage) -> BgpElem {
    let mut attrs = get_relevant_attributes(msg.attributes);

    // TABLE_DUMP v1 carries the same attributes as a v2 RIB entry, so an AS_PATH made of AS_TRANS
    // plus an AS4_PATH has to be merged here as well; reading `as_path` directly reported the
    // 2-byte path (origin AS23456) for every 32-bit network in an old dump.
    let path = attrs.path();

    let origin_asns = path
        .as_ref()
        .map(|as_path| as_path.iter_origins().collect());

    BgpElem {
        timestamp: msg.originated_time as f64,
        elem_type: ElemType::ANNOUNCE,
        peer_ip: msg.peer_ip,
        peer_asn: msg.peer_asn,
        peer_bgp_id: None,
        prefix: msg.prefix,
        next_hop: attrs.next_hop,
        as_path: path,
        origin: attrs.origin,
        origin_asns,
        local_pref: attrs.local_pref,
        med: attrs.med,
        communities: attrs.communities,
        atomic: attrs.atomic,
        aggr_asn: attrs.aggregator.map(|v| v.0),
        aggr_ip: attrs.aggregator.map(|v| v.1),
        only_to_customer: attrs.only_to_customer,
        unknown: attrs.unknown,
        deprecated: attrs.deprecated,
    }
}

#[inline(always)]
pub fn option_to_string<T>(o: &Option<T>) -> String
where
    T: Display,
{
    if let Some(v) = o {
        v.to_string()
    } else {
        String::new()
    }
}

impl From<&BgpElem> for Attributes {
    fn from(value: &BgpElem) -> Self {
        let mut values = Vec::<AttributeValue>::new();
        let mut attributes = Attributes::default();
        let prefix = value.prefix;

        if value.elem_type == ElemType::WITHDRAW {
            values.push(AttributeValue::MpUnreachNlri(Nlri::new_unreachable(prefix)));
            attributes.extend(values);
            return attributes;
        }

        values.push(AttributeValue::MpReachNlri(Nlri::new_reachable(
            prefix,
            value.next_hop,
        )));

        // NEXT_HOP is a 4-octet IPv4 address (RFC 4271 section 4.3). An IPv6
        // next hop, including the RFC 5549 IPv4-over-IPv6 case, travels in
        // MP_REACH_NLRI only: writing it here produces a 16-octet NEXT_HOP
        // that a reader must reject under RFC 7606 and may reinterpret as a
        // truncated IPv4 address.
        if let (true, Some(IpAddr::V4(v4))) = (prefix.prefix.addr().is_ipv4(), value.next_hop) {
            values.push(AttributeValue::NextHop(IpAddr::V4(v4)));
        }

        if let Some(v) = value.as_path.as_ref() {
            // The elem path is the RFC 6793 merged (effective) path, so it
            // always maps to the plain AS_PATH attribute; the segment width is
            // decided by the session's `asn_len` at encode time.
            values.push(AttributeValue::AsPath(v.clone()));
        }

        if let Some(v) = value.origin {
            values.push(AttributeValue::Origin(v));
        }

        if let Some(v) = value.local_pref {
            values.push(AttributeValue::LocalPreference(v));
        }

        if let Some(v) = value.med {
            values.push(AttributeValue::MultiExitDiscriminator(v));
        }

        if value.atomic {
            values.push(AttributeValue::AtomicAggregate);
        }

        if let Some(v) = value.communities.as_ref() {
            let mut communites = vec![];
            let mut extended_communities = vec![];
            let mut ipv6_extended_communities = vec![];
            let mut large_communities = vec![];
            for c in v {
                match c {
                    MetaCommunity::Plain(v) => communites.push(*v),
                    MetaCommunity::Extended(v) => extended_communities.push(*v),
                    MetaCommunity::Large(v) => large_communities.push(*v),
                    MetaCommunity::Ipv6Extended(v) => ipv6_extended_communities.push(*v),
                }
            }
            if !communites.is_empty() {
                values.push(AttributeValue::Communities(communites));
            }
            if !extended_communities.is_empty() {
                values.push(AttributeValue::ExtendedCommunities(extended_communities));
            }
            if !large_communities.is_empty() {
                values.push(AttributeValue::LargeCommunities(large_communities));
            }
            if !ipv6_extended_communities.is_empty() {
                values.push(AttributeValue::Ipv6AddressSpecificExtendedCommunities(
                    ipv6_extended_communities,
                ));
            }
        }

        if let Some(v) = value.aggr_asn {
            let aggregator_id = match value.aggr_ip {
                Some(v) => v,
                None => Ipv4Addr::UNSPECIFIED,
            };
            values.push(AttributeValue::Aggregator {
                asn: v,
                id: aggregator_id,
            });
        }

        if let Some(v) = value.only_to_customer {
            values.push(AttributeValue::OnlyToCustomer(v));
        }

        if let Some(v) = value.unknown.as_ref() {
            for t in v {
                values.push(AttributeValue::Unknown(t.clone()));
            }
        }

        if let Some(v) = value.deprecated.as_ref() {
            for t in v {
                values.push(AttributeValue::Deprecated(t.clone()));
            }
        }

        // Elements carry values without the original wire flags. MRT exports use
        // the four-octet ASN width when sizing AS_PATH, and `promote_extended_flags`
        // sets the EXTENDED length flag on every attribute whose value no longer
        // fits in a one-octet length at that width.
        attributes.extend(values.into_iter().map(Attribute::from));
        attributes.promote_extended_flags(AsnLength::Bits32);
        attributes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BgpkitParser;
    use bytes::Bytes;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;

    #[test]
    fn test_option_to_string() {
        let o1 = Some(1);
        let o2: Option<u32> = None;
        assert_eq!(option_to_string(&o1), "1");
        assert_eq!(option_to_string(&o2), "");
    }

    #[test]
    fn test_rib_elem_size_hint_with_missing_peer() {
        let peer_table = PeerIndexTable::default();
        let mut iter = RecordElemIter::RibAfi {
            peer_table: &peer_table,
            prefix: NetworkPrefix::from_str("203.0.113.0/24").unwrap(),
            entries: vec![RibEntry {
                peer_index: 0,
                path_id: None,
                originated_time: 0,
                attributes: Attributes::default(),
            }]
            .into_iter(),
        };
        assert_eq!(iter.size_hint(), (0, Some(1)));
        assert!(iter.next().is_none(), "the missing peer is skipped");

        let mut peer_table = PeerIndexTable::default();
        let first = peer_table
            .add_peer(Peer::new(
                BgpIdentifier::from_str("10.0.0.1").unwrap(),
                IpAddr::from(Ipv4Addr::new(10, 0, 0, 1)),
                Asn::from(65000u32),
            ))
            .unwrap();
        let second = peer_table
            .add_peer(Peer::new(
                BgpIdentifier::from_str("10.0.0.2").unwrap(),
                IpAddr::from(Ipv4Addr::new(10, 0, 0, 2)),
                Asn::from(65001u32),
            ))
            .unwrap();
        let iter = RecordElemIter::RibAfi {
            peer_table: &peer_table,
            prefix: NetworkPrefix::from_str("203.0.113.0/24").unwrap(),
            entries: vec![
                RibEntry {
                    peer_index: first,
                    path_id: None,
                    originated_time: 0,
                    attributes: Attributes::default(),
                },
                RibEntry {
                    peer_index: 999,
                    path_id: None,
                    originated_time: 0,
                    attributes: Attributes::default(),
                },
                RibEntry {
                    peer_index: second,
                    path_id: None,
                    originated_time: 0,
                    attributes: Attributes::default(),
                },
            ]
            .into_iter(),
        };
        assert_eq!(iter.size_hint(), (2, Some(3)));
        assert_eq!(iter.count(), 2, "the missing peer is skipped");
    }

    fn attributes_of(values: Vec<AttributeValue>) -> Attributes {
        let mut attributes = Attributes::default();
        for value in values {
            attributes.add_attr(value.into());
        }
        attributes
    }

    fn table_dump_message(attributes: Attributes) -> TableDumpMessage {
        TableDumpMessage {
            view_number: 0,
            sequence_number: 0,
            prefix: NetworkPrefix::from_str("192.0.2.0/24").unwrap(),
            status: 1,
            originated_time: 1_600_000_000,
            peer_ip: IpAddr::from(Ipv4Addr::new(192, 0, 2, 1)),
            peer_asn: Asn::new_32bit(64500),
            attributes,
        }
    }

    #[test]
    fn table_dump_v1_merges_as4_path() {
        // A TABLE_DUMP v1 record carries AS_TRANS in AS_PATH and the real 32-bit origin in
        // AS4_PATH. Reading only AS_PATH reported origin AS23456 for such a network.
        let attributes = attributes_of(vec![
            AttributeValue::AsPath(AsPath::from_sequence([23456u32])),
            AttributeValue::As4Path(AsPath::from_sequence([65010u32])),
        ]);
        let elem = table_dump_to_elem(table_dump_message(attributes));
        assert_eq!(elem.as_path.unwrap().to_string(), "65010");
        assert_eq!(elem.origin_asns.unwrap(), vec![Asn::from(65010u32)]);
    }

    #[test]
    fn table_dump_v1_keeps_two_byte_path_without_as4_path() {
        let attributes = attributes_of(vec![AttributeValue::AsPath(AsPath::from_sequence([
            64500u32, 64501u32,
        ]))]);
        let elem = table_dump_to_elem(table_dump_message(attributes));
        assert_eq!(elem.as_path.unwrap().to_string(), "64500 64501");
        assert_eq!(elem.origin_asns.unwrap(), vec![Asn::from(64501u32)]);
    }

    #[test]
    fn test_record_to_elems() {
        let url_table_dump_v1 = "https://data.ris.ripe.net/rrc00/2003.01/bview.20030101.0000.gz";
        let url_table_dump_v2 = "https://data.ris.ripe.net/rrc00/2023.01/bview.20230101.0000.gz";
        let url_bgp4mp = "https://data.ris.ripe.net/rrc00/2021.10/updates.20211001.0000.gz";

        let mut elementor = Elementor::new();
        let parser = BgpkitParser::new(url_table_dump_v1).unwrap();
        let mut record_iter = parser.into_record_iter();
        let record = record_iter.next().unwrap();
        let elems = elementor.record_to_elems(record);
        assert_eq!(elems.len(), 1);

        let parser = BgpkitParser::new(url_table_dump_v2).unwrap();
        let mut record_iter = parser.into_record_iter();
        let peer_index_table = record_iter.next().unwrap();
        let _elems = elementor.record_to_elems(peer_index_table);
        let record = record_iter.next().unwrap();
        let elems = elementor.record_to_elems(record);
        assert!(!elems.is_empty());

        let parser = BgpkitParser::new(url_bgp4mp).unwrap();
        let mut record_iter = parser.into_record_iter();
        let record = record_iter.next().unwrap();
        let elems = elementor.record_to_elems(record);
        assert!(!elems.is_empty());
    }

    #[test]
    fn test_attributes_from_bgp_elem() {
        let mut elem = BgpElem {
            timestamp: 0.0,
            elem_type: ElemType::ANNOUNCE,
            peer_ip: IpAddr::from_str("10.0.0.1").unwrap(),
            peer_asn: Asn::new_32bit(65000),
            peer_bgp_id: None,
            prefix: NetworkPrefix::from_str("10.0.1.0/24").unwrap(),
            next_hop: Some(IpAddr::from_str("10.0.0.2").unwrap()),
            as_path: Some(AsPath::from_sequence([65000, 65001, 65002])),
            origin: Some(Origin::EGP),
            origin_asns: Some(vec![Asn::new_32bit(65000)]),
            local_pref: Some(100),
            med: Some(200),
            communities: Some(vec![
                MetaCommunity::Plain(Community::NoAdvertise),
                MetaCommunity::Extended(ExtendedCommunity::Raw([0, 0, 0, 0, 0, 0, 0, 0])),
                MetaCommunity::Large(LargeCommunity {
                    global_admin: 0,
                    local_data: [0, 0],
                }),
                MetaCommunity::Ipv6Extended(Ipv6AddrExtCommunity {
                    community_type: ExtendedCommunityType::TransitiveTwoOctetAs,
                    subtype: 0,
                    global_admin: Ipv6Addr::from_str("2001:db8::").unwrap(),
                    local_admin: [0, 0],
                }),
            ]),
            atomic: false,
            aggr_asn: Some(Asn::new_32bit(65000)),
            aggr_ip: Some(Ipv4Addr::from_str("10.2.0.0").unwrap()),
            only_to_customer: Some(Asn::new_32bit(65000)),
            unknown: Some(vec![AttrRaw {
                code: AttrType::RESERVED.into(),
                bytes: Bytes::new(),
            }]),
            deprecated: Some(vec![AttrRaw {
                code: AttrType::RESERVED.into(),
                bytes: Bytes::new(),
            }]),
        };

        let _attributes = Attributes::from(&elem);
        elem.elem_type = ElemType::WITHDRAW;
        let _attributes = Attributes::from(&elem);
    }

    #[test]
    fn test_get_relevant_attributes() {
        let attributes = vec![
            AttributeValue::Origin(Origin::IGP),
            AttributeValue::As4Path(AsPath::from_sequence([65000, 65001, 65002])),
            AttributeValue::NextHop(IpAddr::from_str("10.0.0.1").unwrap()),
            AttributeValue::MultiExitDiscriminator(100),
            AttributeValue::LocalPreference(200),
            AttributeValue::AtomicAggregate,
            AttributeValue::Aggregator {
                asn: Asn::new_32bit(65000),
                id: Ipv4Addr::from_str("10.0.0.1").unwrap(),
            },
            AttributeValue::Communities(vec![Community::NoExport]),
            AttributeValue::ExtendedCommunities(vec![ExtendedCommunity::Raw([
                0, 0, 0, 0, 0, 0, 0, 0,
            ])]),
            AttributeValue::LargeCommunities(vec![LargeCommunity {
                global_admin: 0,
                local_data: [0, 0],
            }]),
            AttributeValue::Ipv6AddressSpecificExtendedCommunities(vec![Ipv6AddrExtCommunity {
                community_type: ExtendedCommunityType::TransitiveTwoOctetAs,
                subtype: 0,
                global_admin: Ipv6Addr::from_str("2001:db8::").unwrap(),
                local_admin: [0, 0],
            }]),
            AttributeValue::MpReachNlri(Nlri::new_reachable(
                NetworkPrefix::from_str("10.0.0.0/24").unwrap(),
                Some(IpAddr::from_str("10.0.0.1").unwrap()),
            )),
            AttributeValue::MpUnreachNlri(Nlri::new_unreachable(
                NetworkPrefix::from_str("10.0.0.0/24").unwrap(),
            )),
            AttributeValue::OnlyToCustomer(Asn::new_32bit(65000)),
            AttributeValue::Unknown(AttrRaw {
                code: AttrType::RESERVED.into(),
                bytes: Bytes::new(),
            }),
            AttributeValue::Deprecated(AttrRaw {
                code: AttrType::RESERVED.into(),
                bytes: Bytes::new(),
            }),
        ]
        .into_iter()
        .map(Attribute::from)
        .collect::<Vec<Attribute>>();

        let attributes = Attributes::from(attributes);

        let attrs = get_relevant_attributes(attributes);

        assert_eq!(attrs.origin, Some(Origin::IGP));
        assert_eq!(
            attrs.as4_path,
            Some(AsPath::from_sequence([65000, 65001, 65002]))
        );
        assert_eq!(attrs.next_hop, Some(IpAddr::from_str("10.0.0.1").unwrap()));
        assert_eq!((attrs.med, attrs.local_pref), (Some(100), Some(200)));
        assert!(attrs.atomic);
        // one community of each of the four kinds, in attribute order
        let communities = attrs.communities.unwrap();
        assert_eq!(communities.len(), 4);
        assert_eq!(communities[0], MetaCommunity::Plain(Community::NoExport));
        let prefix = NetworkPrefix::from_str("10.0.0.0/24").unwrap();
        assert_eq!(attrs.announced_prefixes, vec![prefix]);
        assert_eq!(attrs.withdrawn_prefixes, vec![prefix]);
        assert_eq!(attrs.only_to_customer, Some(Asn::new_32bit(65000)));
        assert_eq!(attrs.unknown.map(|v| v.len()), Some(1));
        assert_eq!(attrs.deprecated.map(|v| v.len()), Some(1));
    }

    #[test]
    fn test_next_hop_from_nlri() {
        let attributes = vec![AttributeValue::NextHop(
            IpAddr::from_str("10.0.0.1").unwrap(),
        )]
        .into_iter()
        .map(Attribute::from)
        .collect::<Vec<Attribute>>();

        let attributes = Attributes::from(attributes);

        let next_hop = get_relevant_attributes(attributes).next_hop;

        assert_eq!(next_hop, Some(IpAddr::from_str("10.0.0.1").unwrap()));

        let attributes = vec![AttributeValue::MpReachNlri(Nlri::new_reachable(
            NetworkPrefix::from_str("10.0.0.0/24").unwrap(),
            Some(IpAddr::from_str("10.0.0.2").unwrap()),
        ))]
        .into_iter()
        .map(Attribute::from)
        .collect::<Vec<Attribute>>();

        let attributes = Attributes::from(attributes);

        let next_hop = get_relevant_attributes(attributes).next_hop;

        assert_eq!(next_hop, Some(IpAddr::from_str("10.0.0.2").unwrap()));
    }

    #[test]
    fn test_record_to_elems_iter_equivalence_tabledumpv2_small() {
        // rib-example-small.bz2 is a TableDumpV2 file (starts with PeerIndexTable)
        let url = "https://spaces.bgpkit.org/parser/rib-example-small.bz2";

        let mut elementor = Elementor::new();
        let parser = BgpkitParser::new(url).unwrap();
        let mut record_iter = parser.into_record_iter();

        // Skip the PeerIndexTable
        let peer_index_table = record_iter.next().unwrap();
        let _ = elementor.record_to_elems(peer_index_table);

        // Process the first RIB entry
        let record = record_iter.next().unwrap();
        let elems_vec = elementor.record_to_elems(record.clone());
        let elems_iter: Vec<BgpElem> = elementor.record_to_elems_iter(record).unwrap().collect();
        assert_eq!(elems_vec, elems_iter);
        assert!(!elems_vec.is_empty());
    }

    #[test]
    fn test_record_to_elems_iter_equivalence_bgp4mp() {
        let url = "https://spaces.bgpkit.org/parser/update-example.gz";

        let mut elementor = Elementor::new();
        let parser = BgpkitParser::new(url).unwrap();
        let mut record_iter = parser.into_record_iter();
        let record = record_iter.next().unwrap();

        let elems_vec = elementor.record_to_elems(record.clone());
        let elems_iter: Vec<BgpElem> = elementor.record_to_elems_iter(record).unwrap().collect();
        assert_eq!(elems_vec, elems_iter);
        assert!(!elems_vec.is_empty());
    }

    #[test]
    #[ignore = "requires large RIB file download"]
    fn test_record_to_elems_iter_equivalence_tabledumpv2() {
        let url = "https://data.ris.ripe.net/rrc00/2023.01/bview.20230101.0000.gz";

        let mut elementor = Elementor::new();
        let parser = BgpkitParser::new(url).unwrap();
        let mut record_iter = parser.into_record_iter();

        let peer_index_table = record_iter.next().unwrap();
        let _ = elementor.record_to_elems(peer_index_table);

        let record = record_iter.next().unwrap();
        let elems_vec = elementor.record_to_elems(record.clone());
        let elems_iter: Vec<BgpElem> = elementor.record_to_elems_iter(record).unwrap().collect();
        assert_eq!(elems_vec, elems_iter);
        assert!(!elems_vec.is_empty());
    }

    #[test]
    fn test_record_to_elems_iter_tabledumpv2_with_peer_table() {
        let url = "https://spaces.bgpkit.org/parser/rib-example-small.bz2";

        let parser = BgpkitParser::new(url).unwrap();
        let mut record_iter = parser.into_record_iter();

        let peer_index_table = record_iter.next().unwrap();
        let mut elementor = Elementor::with_peer_table(
            if let MrtMessage::TableDumpV2Message(TableDumpV2Message::PeerIndexTable(pit)) =
                peer_index_table.message
            {
                pit
            } else {
                panic!("Expected PeerIndexTable");
            },
        );

        let record = record_iter.next().unwrap();
        let elems_vec = elementor.record_to_elems(record.clone());
        let elems_iter: Vec<BgpElem> = elementor.record_to_elems_iter(record).unwrap().collect();
        assert_eq!(elems_vec, elems_iter);
        assert!(!elems_vec.is_empty());
    }

    #[test]
    fn test_record_to_elems_iter_error_unexpected_peer_index_table() {
        let url = "https://spaces.bgpkit.org/parser/rib-example-small.bz2";

        let elementor = Elementor::new();
        let parser = BgpkitParser::new(url).unwrap();
        let mut record_iter = parser.into_record_iter();
        let record = record_iter.next().unwrap();

        let result = elementor.record_to_elems_iter(record);
        assert!(matches!(
            result,
            Err(ElemError::UnexpectedPeerIndexTable(_))
        ));
    }

    #[test]
    fn test_record_to_elems_iter_error_missing_peer_table() {
        // rib-example-small.bz2 is a TableDumpV2 file (starts with PeerIndexTable)
        let url = "https://spaces.bgpkit.org/parser/rib-example-small.bz2";

        let elementor = Elementor::new();
        let parser = BgpkitParser::new(url).unwrap();
        let mut record_iter = parser.into_record_iter();

        // Skip the PeerIndexTable without consuming it via record_to_elems
        // which would set the peer table in the elementor
        let _peer_index_table = record_iter.next().unwrap();

        // Now try to process a RIB entry without having set the peer table
        let record = record_iter.next().unwrap();
        let result = elementor.record_to_elems_iter(record);
        assert!(matches!(result, Err(ElemError::MissingPeerTable)));
    }

    #[test]
    fn test_bgp_to_elems_iter_equivalence() {
        let timestamp = 0.0;
        let peer_ip = IpAddr::from_str("10.0.0.1").unwrap();
        let peer_asn = Asn::new_32bit(65000);

        let attributes = vec![
            AttributeValue::Origin(Origin::IGP),
            AttributeValue::AsPath(AsPath::from_sequence([65000, 65001, 65002])),
            AttributeValue::NextHop(peer_ip),
        ]
        .into_iter()
        .map(Attribute::from)
        .collect::<Vec<Attribute>>();
        let attributes = Attributes::from(attributes);

        let announced_prefixes = vec![NetworkPrefix::from_str("10.0.0.0/24").unwrap()];

        let bgp_message = BgpMessage::Update(BgpUpdateMessage {
            attributes,
            announced_prefixes,
            withdrawn_prefixes: vec![],
        });

        let elems_vec =
            Elementor::bgp_to_elems(bgp_message.clone(), timestamp, &peer_ip, &peer_asn);
        let elems_iter: Vec<BgpElem> =
            Elementor::bgp_to_elems_iter(bgp_message, timestamp, &peer_ip, &peer_asn)
                .unwrap()
                .collect();
        assert_eq!(elems_vec, elems_iter);
        assert_eq!(elems_vec.len(), 1);
    }

    #[test]
    fn test_bgp_to_elems_iter_non_update_messages() {
        use std::net::Ipv4Addr;

        let timestamp = 0.0;
        let peer_ip = IpAddr::from_str("10.0.0.1").unwrap();
        let peer_asn = Asn::new_32bit(65000);

        let open_msg = BgpOpenMessage {
            version: 4,
            asn: Asn::new_32bit(1),
            hold_time: 180,
            bgp_identifier: Ipv4Addr::new(192, 0, 2, 1),
            extended_length: false,
            opt_params: vec![],
        };
        assert!(Elementor::bgp_to_elems_iter(
            BgpMessage::Open(open_msg),
            timestamp,
            &peer_ip,
            &peer_asn
        )
        .is_none());

        let notification_msg = BgpNotificationMessage {
            error: BgpError::Unknown(0, 0),
            data: vec![],
        };
        assert!(Elementor::bgp_to_elems_iter(
            BgpMessage::Notification(notification_msg),
            timestamp,
            &peer_ip,
            &peer_asn
        )
        .is_none());

        assert!(Elementor::bgp_to_elems_iter(
            BgpMessage::KeepAlive,
            timestamp,
            &peer_ip,
            &peer_asn
        )
        .is_none());
    }

    #[test]
    fn test_bgp_update_to_elems_iter_equivalence() {
        let timestamp = 0.0;
        let peer_ip = IpAddr::from_str("10.0.0.1").unwrap();
        let peer_asn = Asn::new_32bit(65000);

        let attributes = vec![
            AttributeValue::Origin(Origin::IGP),
            AttributeValue::AsPath(AsPath::from_sequence([65000, 65001, 65002])),
            AttributeValue::NextHop(peer_ip),
        ]
        .into_iter()
        .map(Attribute::from)
        .collect::<Vec<Attribute>>();
        let attributes = Attributes::from(attributes);

        let announced_prefixes = vec![NetworkPrefix::from_str("10.0.0.0/24").unwrap()];
        let withdrawn_prefixes = vec![NetworkPrefix::from_str("10.0.1.0/24").unwrap()];

        let update = BgpUpdateMessage {
            attributes,
            announced_prefixes,
            withdrawn_prefixes,
        };

        let elems_vec =
            Elementor::bgp_update_to_elems(update.clone(), timestamp, &peer_ip, &peer_asn);
        let elems_iter: Vec<BgpElem> =
            Elementor::bgp_update_to_elems_iter(update, timestamp, &peer_ip, &peer_asn).collect();
        assert_eq!(elems_vec, elems_iter);
        assert_eq!(elems_vec.len(), 2);
    }

    /// RFC 4271 §4.3: a prefix listed in both WITHDRAWN ROUTES and NLRI counts as not withdrawn,
    /// so replaying the elements leaves the route announced. The message keeps both lists.
    #[test]
    fn test_bgp_update_to_elems_drops_reannounced_withdrawal() {
        let peer_ip = IpAddr::from_str("10.0.0.1").unwrap();
        let peer_asn = Asn::new_32bit(65000);
        let attributes = Attributes::from(vec![Attribute::from(AttributeValue::AsPath(
            AsPath::from_sequence([65000, 65001]),
        ))]);
        let both = NetworkPrefix::from_str("10.0.0.0/24").unwrap();
        let only_withdrawn = NetworkPrefix::from_str("10.0.1.0/24").unwrap();

        let update = BgpUpdateMessage {
            attributes,
            announced_prefixes: vec![both],
            withdrawn_prefixes: vec![both, only_withdrawn],
        };

        let elems = Elementor::bgp_update_to_elems(update.clone(), 0.0, &peer_ip, &peer_asn);
        let summary: Vec<(ElemType, NetworkPrefix)> =
            elems.iter().map(|e| (e.elem_type, e.prefix)).collect();
        assert_eq!(
            summary,
            vec![
                (ElemType::ANNOUNCE, both),
                (ElemType::WITHDRAW, only_withdrawn)
            ]
        );
        assert_eq!(update.withdrawn_prefixes, vec![both, only_withdrawn]);
    }

    #[test]
    fn test_bgp_update_to_elems_iter_shares_attributes_across_prefixes() {
        let peer_ip = IpAddr::from_str("10.0.0.1").unwrap();
        let peer_asn = Asn::new_32bit(65000);
        let as_path = AsPath::from_sequence([65000, 65001, 65002]);
        let unknown = AttrRaw {
            code: 254,
            bytes: Bytes::from_static(&[1, 2]),
        };

        let attributes = vec![
            AttributeValue::AsPath(as_path.clone()),
            AttributeValue::Communities(vec![Community::NoExport]),
            AttributeValue::Unknown(unknown.clone()),
            AttributeValue::MpReachNlri(Nlri::new_reachable(
                NetworkPrefix::from_str("2001:db8::/32").unwrap(),
                Some(IpAddr::from_str("2001:db8::1").unwrap()),
            )),
        ]
        .into_iter()
        .map(Attribute::from)
        .collect::<Vec<Attribute>>();

        let update = BgpUpdateMessage {
            attributes: Attributes::from(attributes),
            announced_prefixes: vec![
                NetworkPrefix::from_str("10.0.0.0/24").unwrap(),
                NetworkPrefix::from_str("10.0.2.0/24").unwrap(),
            ],
            withdrawn_prefixes: vec![NetworkPrefix::from_str("10.0.1.0/24").unwrap()],
        };

        let mut iter = Elementor::bgp_update_to_elems_iter(update, 0.0, &peer_ip, &peer_asn);
        assert_eq!(iter.size_hint(), (4, Some(4)));
        let elems: Vec<BgpElem> = iter.by_ref().collect();
        assert_eq!(iter.size_hint(), (0, Some(0)));

        // the classic NLRI first, then the MP_REACH_NLRI prefix; the last announcement takes
        // the shared attributes rather than cloning them, so it must match the others
        let announced: Vec<&BgpElem> = elems.iter().filter(|e| e.elem_type.is_announce()).collect();
        assert_eq!(announced.len(), 3);
        assert_eq!(
            announced[2].prefix,
            NetworkPrefix::from_str("2001:db8::/32").unwrap()
        );
        for elem in &announced {
            assert_eq!(elem.as_path.as_ref(), Some(&as_path));
            assert_eq!(elem.origin_asns, Some(vec![Asn::new_32bit(65002)]));
            assert_eq!(
                elem.communities,
                Some(vec![MetaCommunity::Plain(Community::NoExport)])
            );
            assert_eq!(elem.unknown, Some(vec![unknown.clone()]));
        }

        let withdrawn = elems.last().unwrap();
        assert_eq!(withdrawn.elem_type, ElemType::WITHDRAW);
        assert_eq!(withdrawn.as_path, None);
        assert_eq!(withdrawn.communities, None);
    }

    #[test]
    fn test_record_elem_iter_size_hint() {
        use std::collections::HashMap;

        let peer_table = PeerIndexTable {
            collector_bgp_id: BgpIdentifier::from_str("10.0.0.1").unwrap(),
            view_name: "".to_string(),
            id_peer_map: HashMap::new(),
            peer_ip_id_map: HashMap::new(),
        };

        let entries: Vec<RibEntry> = vec![];
        let iter = RecordElemIter::RibAfi {
            peer_table: &peer_table,
            prefix: NetworkPrefix::from_str("10.0.0.0/24").unwrap(),
            entries: entries.into_iter(),
        };
        assert_eq!(iter.size_hint(), (0, Some(0)));

        let mut peer_table = PeerIndexTable::default();
        let peer_indices: Vec<u16> = (0..5)
            .map(|i| {
                let peer = Peer::new(
                    BgpIdentifier::from_str("10.0.0.1").unwrap(),
                    IpAddr::from(Ipv4Addr::new(10, 0, 0, (i + 1) as u8)),
                    Asn::from(65000u32 + i as u32),
                );
                peer_table.add_peer(peer).unwrap()
            })
            .collect();
        let entries: Vec<RibEntry> = peer_indices
            .into_iter()
            .map(|peer_index| RibEntry {
                peer_index,
                originated_time: 0,
                path_id: None,
                attributes: Attributes::default(),
            })
            .collect();
        let iter = RecordElemIter::RibAfi {
            peer_table: &peer_table,
            prefix: NetworkPrefix::from_str("10.0.0.0/24").unwrap(),
            entries: entries.into_iter(),
        };
        assert_eq!(iter.size_hint(), (5, Some(5)));
    }

    #[test]
    fn test_pending_elems_rib_entries() {
        use std::collections::HashMap;

        let peer = Peer::new(
            BgpIdentifier::from_str("10.0.0.2").unwrap(),
            IpAddr::from_str("10.0.0.2").unwrap(),
            Asn::new_32bit(65002),
        );
        let peer_table = PeerIndexTable {
            collector_bgp_id: BgpIdentifier::from_str("10.0.0.1").unwrap(),
            view_name: "".to_string(),
            id_peer_map: HashMap::from([(0, peer)]),
            peer_ip_id_map: HashMap::new(),
        };
        let prefix = NetworkPrefix::from_str("10.0.0.0/24").unwrap();
        // peer 0 is in the table, peer 7 is not
        let pending = || PendingElems::RibAfi {
            prefix,
            entries: [0, 0, 7, 0]
                .map(|peer_index| RibEntry {
                    peer_index,
                    originated_time: 0,
                    path_id: None,
                    attributes: Attributes::default(),
                })
                .to_vec()
                .into_iter(),
        };

        // an entry naming a peer the table does not have is skipped; the entries behind it are
        // still served, and the record ends only when the entries run out
        let mut elems = pending();
        let first = elems.next_elem(Some(&peer_table)).unwrap();
        assert_eq!(first.prefix, prefix);
        assert_eq!(first.peer_asn, Asn::new_32bit(65002));
        assert!(elems.next_elem(Some(&peer_table)).is_some());
        assert!(
            elems.next_elem(Some(&peer_table)).is_some(),
            "the entry after the unknown peer index must survive"
        );
        assert!(elems.next_elem(Some(&peer_table)).is_none());

        // without a peer table nothing is produced
        let mut elems = pending();
        assert!(elems.next_elem(None).is_none());
    }

    /// One path attribute with a one-octet length; the optional codes carry the optional bit.
    fn duplicate_attr(code: u8, body: &[u8]) -> Vec<u8> {
        let flags = match code {
            4 | 7 | 14 | 17 | 18 | 35 => 0x80,
            _ => 0x40,
        };
        let mut out = vec![flags, code, body.len() as u8];
        out.extend_from_slice(body);
        out
    }

    /// A one-segment `AS_SEQUENCE` of 4-octet AS numbers.
    fn as_path_attr_body(asns: &[u32]) -> Vec<u8> {
        let mut body = vec![2u8, asns.len() as u8];
        for asn in asns {
            body.extend_from_slice(&asn.to_be_bytes());
        }
        body
    }

    fn mp_reach_attr_body(next_hop: [u8; 4], prefix: [u8; 3]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&1u16.to_be_bytes()); // AFI 1
        body.push(1); // SAFI 1
        body.push(4); // next-hop length
        body.extend_from_slice(&next_hop);
        body.push(0); // reserved
        body.push(24);
        body.extend_from_slice(&prefix);
        body
    }

    /// Every attribute the element path reads, twice, with distinguishable values. The aggregator
    /// pair appears in both orders because RFC 6793 §4.2.3 makes its answer depend on the type of
    /// the attribute, never on where it sat in the block.
    fn duplicate_attributes_wire(as4_aggregator_first: bool) -> Vec<u8> {
        let mut parts = vec![
            duplicate_attr(1, &[0]),
            duplicate_attr(1, &[1]),
            duplicate_attr(4, &100u32.to_be_bytes()),
            duplicate_attr(4, &200u32.to_be_bytes()),
            duplicate_attr(5, &300u32.to_be_bytes()),
            duplicate_attr(5, &400u32.to_be_bytes()),
            duplicate_attr(2, &as_path_attr_body(&[3356, 174])),
            duplicate_attr(2, &as_path_attr_body(&[64500])),
            duplicate_attr(17, &as_path_attr_body(&[400644])),
            duplicate_attr(17, &as_path_attr_body(&[64510])),
            duplicate_attr(3, &[192, 0, 2, 254]),
            duplicate_attr(3, &[192, 0, 2, 253]),
            duplicate_attr(35, &65001u32.to_be_bytes()),
            duplicate_attr(35, &65002u32.to_be_bytes()),
            duplicate_attr(14, &mp_reach_attr_body([192, 0, 2, 200], [203, 0, 113])),
            duplicate_attr(14, &mp_reach_attr_body([192, 0, 2, 201], [198, 51, 100])),
        ];
        let mut aggregator = 23456u16.to_be_bytes().to_vec();
        aggregator.extend_from_slice(&[192, 0, 2, 1]);
        let mut as4_aggregator = 65010u32.to_be_bytes().to_vec();
        as4_aggregator.extend_from_slice(&[192, 0, 2, 2]);
        if as4_aggregator_first {
            parts.push(duplicate_attr(18, &as4_aggregator));
            parts.push(duplicate_attr(7, &aggregator));
        } else {
            parts.push(duplicate_attr(7, &aggregator));
            parts.push(duplicate_attr(18, &as4_aggregator));
        }
        parts.concat()
    }

    /// RFC 4271 forbids duplicate path attributes, but the parser accepts them and records a
    /// finding. Every reader must then answer with the same copy, and that copy is the first one:
    /// the one the `Attributes` accessors report and the one the element path has to carry.
    #[test]
    fn duplicate_attributes_keep_the_first_occurrence() {
        for as4_aggregator_first in [false, true] {
            let attributes = crate::parser::bgp::attributes::parse_attributes(
                Bytes::from(duplicate_attributes_wire(as4_aggregator_first)),
                &AsnLength::Bits32,
                false,
                None,
                None,
                None,
            )
            .unwrap();

            // The accessor answer.
            assert_eq!(attributes.origin(), Origin::IGP);
            assert_eq!(attributes.multi_exit_discriminator(), Some(100));
            assert_eq!(attributes.local_preference(), Some(300));
            assert_eq!(
                attributes.next_hop(),
                Some(IpAddr::from(Ipv4Addr::new(192, 0, 2, 254)))
            );
            assert_eq!(attributes.only_to_customer(), Some(Asn::from(65001u32)));
            assert_eq!(attributes.as_path().unwrap().to_string(), "3356 174");
            assert_eq!(attributes.as4_path().unwrap().to_string(), "400644");
            // AS_TRANS in AGGREGATOR is replaced by the AS4_AGGREGATOR value in either order.
            assert_eq!(
                attributes.aggregator(),
                Some((Asn::new_32bit(65010), Ipv4Addr::new(192, 0, 2, 2)))
            );

            // The element answer.
            let mut relevant = get_relevant_attributes(attributes);
            assert_eq!(relevant.origin, Some(Origin::IGP));
            assert_eq!(relevant.med, Some(100));
            assert_eq!(relevant.local_pref, Some(300));
            // RFC 4760 §3: the MP_REACH_NLRI next hop wins for its prefixes; the NEXT_HOP
            // attribute stays available for classic NLRI on the same update.
            assert_eq!(
                relevant.next_hop,
                Some(IpAddr::from(Ipv4Addr::new(192, 0, 2, 200)))
            );
            assert_eq!(
                relevant.next_hop_attribute,
                Some(IpAddr::from(Ipv4Addr::new(192, 0, 2, 254)))
            );
            assert_eq!(relevant.only_to_customer, Some(Asn::from(65001u32)));
            assert_eq!(
                relevant.aggregator,
                Some((Asn::new_32bit(65010), Ipv4Addr::new(192, 0, 2, 2)))
            );
            assert_eq!(
                relevant
                    .announced_prefixes
                    .iter()
                    .map(|prefix| prefix.prefix.to_string())
                    .collect::<Vec<_>>(),
                vec!["203.0.113.0/24".to_string()]
            );
            assert_eq!(relevant.path().unwrap().to_string(), "3356 400644");
        }
    }

    #[test]
    fn test_elem_to_attributes_promotes_extended_flag_for_long_as_path() {
        // 64 four-octet ASNs encode to 2 + 64 * 4 = 258 octets, past the
        // one-octet length field, so the AS_PATH attribute must carry EXTENDED.
        let seq: Vec<u32> = (0..64).map(|i| 65000 + i).collect();
        let elem = BgpElem {
            timestamp: 0.0,
            elem_type: ElemType::ANNOUNCE,
            peer_ip: IpAddr::from_str("10.0.0.1").unwrap(),
            peer_asn: Asn::new_32bit(65000),
            peer_bgp_id: None,
            prefix: NetworkPrefix::from_str("10.0.1.0/24").unwrap(),
            next_hop: Some(IpAddr::from_str("10.0.0.2").unwrap()),
            as_path: Some(AsPath::from_sequence(seq)),
            origin: Some(Origin::IGP),
            origin_asns: None,
            local_pref: None,
            med: None,
            communities: None,
            atomic: false,
            aggr_asn: None,
            aggr_ip: None,
            only_to_customer: None,
            unknown: None,
            deprecated: None,
        };

        let attributes = Attributes::from(&elem);
        let as_path = attributes
            .get_attr(AttrType::AS_PATH)
            .expect("AS_PATH attribute");
        assert!(
            as_path.is_extended(),
            "AS_PATH must use the extended length flag"
        );

        // A short AS_PATH stays within one length octet and keeps the plain flag.
        let mut short = elem;
        short.as_path = Some(AsPath::from_sequence(vec![65000u32, 65001]));
        let attributes = Attributes::from(&short);
        let as_path = attributes
            .get_attr(AttrType::AS_PATH)
            .expect("AS_PATH attribute");
        assert!(!as_path.is_extended());
    }
}
