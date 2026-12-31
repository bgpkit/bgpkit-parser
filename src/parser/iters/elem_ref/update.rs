//! The elements a `BGP4MP` update declares, and the walk that finds them.
//!
//! The NLRI sections and the attribute walk go through the owned parsers, so a family, a next-hop
//! width or an ADD-PATH guess behaves the same here as it does on the owned path.
//!
//! This walk is what makes a borrowed read of an update possible, and it is on the hot path of
//! `BgpkitParser::count_elems` and of the CLI's element count: both walk these entries without
//! building an owned element. `into_elem_iter` deliberately stays on the owned path for updates.

use super::*;

/// The peers of a `PEER_INDEX_TABLE` body, in the order their indices name.
///
/// The owned parser decodes the table; this only turns its map back into a vector, so the hot path
/// keeps an indexed lookup and the wire format has one owner.
pub(super) fn parse_peer_index_vec(data: &[u8]) -> Result<Vec<Peer>, ParserError> {
    let table =
        crate::parser::mrt::messages::table_dump_v2::peer_index_table::parse_peer_index_table(
            &mut bytes::Bytes::copy_from_slice(data),
        )?;
    let mut peers_by_index = table.id_peer_map;
    let count = peers_by_index
        .keys()
        .max()
        .map_or(0, |max| *max as usize + 1);
    let mut peers = Vec::with_capacity(count);
    for index in 0..count {
        match peers_by_index.remove(&(index as u16)) {
            Some(peer) => peers.push(peer),
            // An index the table skips would silently shift every later peer.
            None => {
                return Err(ParserError::ParseError(format!(
                    "peer index table skips index {index}"
                )))
            }
        }
    }
    Ok(peers)
}

/// Whether every attribute header in the block can be read.
///
/// The owned path fails the record when a header itself is unreadable, because it cannot tell where
/// the next attribute begins: three octets left with the extended-length flag set is that case. A
/// body that runs past the end is different — the owned path keeps the attributes it already read
/// and records a finding — so that ends the walk instead of failing it.
pub(super) fn attribute_block_walks(attrs: &[u8]) -> bool {
    // One scan answers both questions: an unreadable header fails the record, and a value that runs
    // past the block ends the usable prefix instead.
    matches!(scan_attr_block(attrs), AttrBlockScan::Usable { .. })
}

/// The prefixes of one classic NLRI section, read by the same parser the owned path uses.
///
/// Sharing that parser is the point: it carries the ADD-PATH heuristic for a block that starts with
/// `0x00`, and a section it cannot read contributes no prefixes here exactly as it contributes none
/// there.
fn classic_nlri(section: &[u8], add_path: bool) -> Vec<NetworkPrefix> {
    if section.is_empty() {
        return Vec::new();
    }
    crate::parser::utils::parse_nlri_list(
        bytes::Bytes::copy_from_slice(section),
        add_path,
        &Afi::Ipv4,
    )
    .unwrap_or_default()
}

/// Append the prefixes of one classic NLRI section, which is always IPv4 unicast.
fn push_classic_entries(
    prefixes: Vec<NetworkPrefix>,
    add_path: bool,
    elem_type: ElemType,
    out: &mut Vec<UpdateEntry>,
) {
    let flags = afi_flags(&Afi::Ipv4, Safi::Unicast, add_path);
    out.extend(prefixes.into_iter().map(|prefix| UpdateEntry {
        prefix,
        elem_type,
        flags,
    }));
}

fn afi_flags(afi: &Afi, safi: Safi, add_path: bool) -> u8 {
    let mut flags = 0u8;
    if add_path {
        flags |= crate::parser::mrt::frame::FLAG_ADD_PATH;
    }
    if *afi == Afi::Ipv6 {
        flags |= FLAG_AFI_IPV6;
    }
    if safi == Safi::Multicast {
        flags |= FLAG_SAFI_MULTICAST;
    }
    flags
}

/// The borrowed elements of the update record currently in the frame buffer.
/// Build the element batch for the update whose walk already ran.
pub(super) fn update_record_elems<'a>(
    state: &'a mut ElemViewState,
    body_len: usize,
    header: CommonHeader,
    peer_ip: IpAddr,
    peer_asn: Asn,
    timestamp: f64,
) -> Option<RecordElems<'a>> {
    let (offset, len) = state.update_attrs;
    let next_hops = state.update_next_hops;
    let entries = &state.update_entries;
    let attrs = state.body_buf.get(offset..offset.checked_add(len)?)?;
    // `body_len` bounds the active record; a range outside it means the walk and this read disagree.
    if offset + len > body_len {
        return None;
    }
    // The record is served, so the loss is reported here: the fallback path parses the record
    // itself and reports its own mismatch, and a record that fails this check logs nothing. Taking
    // the value keeps it from outliving the record it describes.
    if let Some((declared, available)) = state.update_truncated.take() {
        crate::parser::bgp::messages::warn_on_body_length_mismatch(declared, available);
    }
    if state.update_bad_marker {
        state.update_bad_marker = false;
        crate::parser::bgp::messages::warn_on_bad_bgp_marker();
    }
    Some(RecordElems::update(
        header, entries, attrs, peer_ip, peer_asn, timestamp, next_hops,
    ))
}

/// Report a trailing attribute whose length runs past the block, as the owned walker does.
fn warn_on_truncated_attribute(attrs: &[u8]) {
    let mut rest = attrs;
    while let Some((_, value, next)) = next_attr_tlv(rest) {
        let _ = value;
        rest = next;
    }
    // The owned walker stops at three octets and reports the truncated attribute; a shorter tail is
    // silence there, so it is silence here.
    if rest.len() >= 3 {
        warn!(
            "attribute encodes a length longer than the remaining attribute data; ignoring the rest"
        );
    }
}

/// What the walk found for one `BGP4MP` update.
pub(crate) struct FilledUpdate<'a> {
    /// The attribute block, as a slice of the record body.
    pub(super) attrs: &'a [u8],
    /// The next hop for the update's classic NLRI elements: NEXT_HOP, else the MP_REACH next hop.
    pub(super) next_hop: Option<IpAddr>,
    /// The next hop for the update's MP_REACH_NLRI elements: its own next hop, else NEXT_HOP.
    pub(super) mp_next_hop: Option<IpAddr>,
    /// Declared and present body lengths when the BGP header overstates what the record holds.
    ///
    /// The walk reports the pair instead of logging it: a record this walk cannot finish falls
    /// back to the owned parser, which reports the same mismatch itself, so logging here would
    /// report one truncated message twice. The caller logs it once the record is served.
    pub(super) truncated_message: Option<(usize, usize)>,
    /// Whether the BGP marker is not 16 bytes of `0xFF`.
    ///
    /// Reported by the caller once the record is served, for the same reason as
    /// [`Self::truncated_message`].
    pub(super) bad_marker: bool,
    /// Whether the UPDATE carried classic IPv4 announced NLRI bytes.
    pub(super) classic_announced: bool,
}

pub(crate) fn fill_update_entries<'a>(
    body: &'a [u8],
    subtype: u16,
    out: &mut Vec<UpdateEntry>,
) -> Option<FilledUpdate<'a>> {
    out.clear();
    let add_path = match Bgp4MpType::try_from(subtype).ok()? {
        Bgp4MpType::MessageAs4 | Bgp4MpType::MessageAs4Local => false,
        Bgp4MpType::MessageAs4Addpath | Bgp4MpType::MessageLocalAs4Addpath => true,
        _ => return None,
    };
    let mut rest = body.get(4 * 2..)?;
    if rest.len() < 4 {
        return None;
    }
    let ip_len = match u16::from_be_bytes([rest[2], rest[3]]) {
        1 => 4,
        2 => 16,
        _ => return None,
    };
    rest = rest.get(4 + ip_len * 2..)?;
    // The BGP message: 16-byte marker, a two-byte length counting the whole message, and a one-byte
    // type. Only an UPDATE carries NLRI, and the length bounds what follows: the owned parser
    // rejects a body that runs past it, and octets after it are not NLRI.
    if rest.len() < 19 || rest[18] != 2 {
        return None;
    }
    let bad_marker = rest[..16] != [0xFF; 16];
    let message_len = u16::from_be_bytes([rest[16], rest[17]]) as usize;
    if message_len < 19 {
        return None;
    }
    // The owned parser clamps a declared length that runs past the body instead of rejecting the
    // record, so the same octets are read here. The clamp loses the trailing NLRI, so it is kept
    // and reported by whoever serves the record.
    let available = rest.len() - 19;
    let declared = message_len - 19;
    let truncated_message = (declared != available).then_some((declared, available));
    rest = rest.get(19..19 + declared.min(available))?;
    if rest.len() < 2 {
        return None;
    }
    let withdrawn_len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
    rest = rest.get(2..)?;
    if rest.len() < withdrawn_len + 2 {
        return None;
    }
    let withdrawn = &rest[..withdrawn_len];
    rest = &rest[withdrawn_len..];
    let attr_len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
    rest = rest.get(2..)?;
    if rest.len() < attr_len {
        return None;
    }
    let attrs = &rest[..attr_len];
    let announced = &rest[attr_len..];
    // An attribute block that cannot be walked fails the whole UPDATE on the owned path, including
    // when the walker never reaches an MP attribute.
    if !attribute_block_walks(attrs) {
        return None;
    }
    // One record, one warning: a trailing attribute that runs past the block is reported here
    // instead of once per element the record yields.
    warn_on_truncated_attribute(attrs);

    // Each MP attribute is decoded here, once. A duplicate keeps the first occurrence that decodes,
    // which is what `get_relevant_attributes` reports, and the record's next hop comes out of the
    // same decode.
    let mut next_hop: Option<IpAddr> = None;
    let mut reach: Option<crate::models::Nlri> = None;
    let mut unreach: Option<crate::models::Nlri> = None;
    let mut plain_next_hop: Option<IpAddr> = None;
    let mut pos = 0usize;
    // A truncated attribute is reported once per record by `warn_on_truncated_attribute`, so the
    // walk simply stops when the next header does not fit.
    while let Some((code, start, end)) = next_attr_bounds(attrs, pos) {
        let value = &attrs[start..end];
        match code {
            3 => {
                let mut value = value;
                if plain_next_hop.is_none() {
                    if let Ok(address) = value.read_address(&Afi::Ipv4) {
                        plain_next_hop = Some(address);
                    }
                }
            }
            14 if reach.is_none() => {
                // The first decodable `MP_REACH_NLRI` decides, even when it carries no next hop, so a
                // later one must not fill the gap.
                if let Ok(crate::models::AttributeValue::MpReachNlri(nlri)) =
                    crate::parser::bgp::attributes::parse_nlri(
                        bytes::Bytes::copy_from_slice(value),
                        &None,
                        &None,
                        &None,
                        true,
                        add_path,
                    )
                {
                    next_hop = nlri.next_hop.map(|next_hop| next_hop.global_addr());
                    reach = Some(nlri);
                }
            }
            15 if unreach.is_none() => {
                if let Ok(crate::models::AttributeValue::MpUnreachNlri(nlri)) =
                    crate::parser::bgp::attributes::parse_nlri(
                        bytes::Bytes::copy_from_slice(value),
                        &None,
                        &None,
                        &None,
                        false,
                        add_path,
                    )
                {
                    unreach = Some(nlri);
                }
            }
            _ => {}
        }
        pos = end;
    }
    // RFC 4760 §3: an UPDATE whose reachability is carried in MP_REACH_NLRI ignores a NEXT_HOP
    // attribute for those destinations; classic NLRI keeps NEXT_HOP. Each falls back to the
    // other next hop when its own is absent.
    let mp_next_hop = next_hop.or(plain_next_hop);
    let next_hop = plain_next_hop.or(mp_next_hop);

    let announced = classic_nlri(announced, add_path);
    let classic_announced = !announced.is_empty();
    let mut withdrawn = classic_nlri(withdrawn, add_path);
    // RFC 4271 §4.3: a prefix this UPDATE also announces counts as not withdrawn, as on the owned
    // path.
    crate::parser::utils::drop_reannounced_withdrawals(&mut withdrawn, &announced);

    push_classic_entries(announced, add_path, ElemType::ANNOUNCE, out);
    if let Some(nlri) = reach {
        push_nlri_entries(nlri, add_path, ElemType::ANNOUNCE, out);
    }
    push_classic_entries(withdrawn, add_path, ElemType::WITHDRAW, out);
    if let Some(nlri) = unreach {
        push_nlri_entries(nlri, add_path, ElemType::WITHDRAW, out);
    }
    Some(FilledUpdate {
        attrs,
        next_hop,
        mp_next_hop,
        truncated_message,
        bad_marker,
        classic_announced,
    })
}

/// Append the prefixes one decoded `MP_REACH_NLRI` / `MP_UNREACH_NLRI` carries.
fn push_nlri_entries(
    nlri: crate::models::Nlri,
    _add_path: bool,
    elem_type: ElemType,
    out: &mut Vec<UpdateEntry>,
) {
    let flags = afi_flags(&nlri.afi, nlri.safi, _add_path) | FLAG_MP_NLRI;
    out.extend(nlri.prefixes.into_iter().map(|prefix| UpdateEntry {
        prefix,
        elem_type,
        flags,
    }));
}
