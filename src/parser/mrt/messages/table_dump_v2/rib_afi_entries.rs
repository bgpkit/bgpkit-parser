use crate::bgp::attributes::parse_attributes;
use crate::encoder::sink::with_u16_len;
use crate::error::{check_max, EncodingError};
use crate::models::{
    Afi, AsnLength, AttributeValue, NetworkPrefix, RibAfiEntries, RibEntry, RibGenericEntries,
    Safi, TableDumpV2Type,
};
use crate::parser::ReadUtils;
use crate::ParserError;
use bytes::{Buf, BufMut, Bytes, BytesMut};

fn extract_afi_safi_from_rib_type(
    rib_type: &TableDumpV2Type,
) -> Result<(Afi, Safi, bool), ParserError> {
    crate::parser::mrt::frame::rib_afi_safi(*rib_type)
        .ok_or_else(|| ParserError::ParseError(format!("wrong RIB type for parsing: {rib_type:?}")))
}

pub(crate) const fn rib_entry_min_len(is_add_path: bool) -> usize {
    2 /*peer_index*/ + 4 /*time*/ + 2 /*attr_len*/ + if is_add_path { 4 } else { 0 }
}

/// The attribute flag bit that switches the length field to two octets.
const ATTR_EXTENDED_FLAG: u8 = 0x10;

/// Reject an attribute block whose header list the attribute walker cannot even frame.
///
/// [`parse_attributes`](crate::parser::bgp::attributes::parse_attributes) reads a 3-byte header
/// through `read_u16` when the extended-length flag is set, so a block that starts such a header
/// with only one byte left for its length returns `Err` instead of a validation warning (a length
/// overrun is only a warning). Every other header shape the entry framing check accepts is either
/// decoded or reported as a warning by the walker; this mirrors that one fatal shape so the
/// borrowed and route views reject the same records as the owned decoder.
fn validate_attribute_header_frames(mut block: &[u8]) -> Result<(), ParserError> {
    while block.len() >= 3 {
        let (header_len, attr_len) = if block[0] & ATTR_EXTENDED_FLAG != 0 {
            if block.len() < 4 {
                return Err(ParserError::TruncatedMsg(
                    "truncated attribute header".to_string(),
                ));
            }
            (4usize, u16::from_be_bytes([block[2], block[3]]) as usize)
        } else {
            (3usize, block[2] as usize)
        };
        let end = header_len + attr_len;
        if end > block.len() {
            break;
        }
        block = &block[end..];
    }
    Ok(())
}

/// Check that `data` frames `entry_count` RIB entries, header, attribute payload and readable
/// attribute headers included.
///
/// RIB entries are self-delimiting through their attribute length; the record body has no other
/// framing. Every iterator (owned record parse, borrowed RIB view, route iterator) asks this
/// before it starts producing entries from the block, so a record whose entry list is cut short
/// or whose attribute headers cannot be framed is a record-level [`ParserError::TruncatedMsg`]
/// everywhere instead of silently yielding the entries that happened to fit.
pub(crate) fn validate_rib_afi_entry_frames(
    mut data: &[u8],
    is_add_path: bool,
    entry_count: u16,
) -> Result<(), ParserError> {
    let header_len = rib_entry_min_len(is_add_path);
    for _ in 0..entry_count {
        if data.len() < header_len {
            return Err(ParserError::TruncatedMsg(
                "truncated RIB entry header".to_string(),
            ));
        }
        let attr_len = u16::from_be_bytes([data[header_len - 2], data[header_len - 1]]) as usize;
        let end = header_len + attr_len;
        if data.len() < end {
            return Err(ParserError::TruncatedMsg(
                "truncated RIB entry attributes".to_string(),
            ));
        }
        validate_attribute_header_frames(&data[header_len..end])?;
        data = &data[end..];
    }
    Ok(())
}

/// RIB AFI-specific entries
///
/// https://tools.ietf.org/html/rfc6396#section-4.3
pub fn parse_rib_afi_entries(
    data: &mut Bytes,
    rib_type: TableDumpV2Type,
) -> Result<RibAfiEntries, ParserError> {
    let (afi, safi, is_add_path) = extract_afi_safi_from_rib_type(&rib_type)?;

    let sequence_number = data.read_u32()?;

    // NOTE: here we parse the prefix as only length and prefix, the path identifier for add_path
    //       entry is not handled here. We follow RFC6396 here https://www.rfc-editor.org/rfc/rfc6396.html#section-4.3.2
    let prefix = data.read_nlri_prefix(&afi, false)?;

    let entry_count = data.read_u16()?;
    // Pre-allocate cautiously to avoid overflow/OOM with malformed inputs. One slot per entry:
    // the RIB wire format never carries more entries than the remaining bytes can express.
    let min_entry_size = rib_entry_min_len(is_add_path);
    let max_possible = data.remaining() / min_entry_size;
    let reserve = (entry_count as usize).min(max_possible);
    let mut rib_entries = Vec::with_capacity(reserve);

    validate_rib_afi_entry_frames(data.as_ref(), is_add_path, entry_count)?;

    for _i in 0..entry_count {
        let entry = parse_rib_entry(data, is_add_path, &afi, &safi, prefix)?;
        rib_entries.push(entry);
    }

    Ok(RibAfiEntries {
        rib_type,
        sequence_number,
        prefix,
        rib_entries,
    })
}

/// Parse a RIB_GENERIC (subtype 6) or RIB_GENERIC_ADDPATH (subtype 12) body.
///
/// RFC 6396 §4.3.3 defines the RIB_GENERIC header: Sequence Number, AFI,
/// SAFI, one NLRI specific to the AFI/SAFI, Entry Count and RIB entries.
/// RFC 8050 §4.2 adds RIB_GENERIC_ADDPATH: the single NLRI carries a 4-octet
/// Path Identifier before it, while the RIB Entries are not redefined and
/// carry no path identifier.
pub fn parse_rib_generic_entries(
    data: &mut Bytes,
    rib_type: TableDumpV2Type,
) -> Result<RibGenericEntries, ParserError> {
    let sequence_number = data.read_u32()?;
    let afi_number = data.read_u16()?;
    let safi_number = data.read_u8()?;
    let afi = Afi::try_from(afi_number)
        .map_err(|_| ParserError::ParseError(format!("Unknown AFI {afi_number} in RIB_GENERIC")))?;
    let safi = Safi::try_from(safi_number).map_err(|_| {
        ParserError::ParseError(format!("Unknown SAFI {safi_number} in RIB_GENERIC"))
    })?;
    if !matches!(afi, Afi::Ipv4 | Afi::Ipv6) || !matches!(safi, Safi::Unicast | Safi::Multicast) {
        // Only the plain IP prefix families share the modeled NetworkPrefix
        // NLRI; Flow-Spec, labeled, VPN and CT NLRIs would be misread as bare
        // prefixes and desynchronize the entry list.
        return Err(ParserError::Unsupported(format!(
            "RIB_GENERIC family {afi:?}/{safi:?} is not supported by the IP prefix decoder"
        )));
    }
    let is_add_path = matches!(rib_type, TableDumpV2Type::RibGenericAddPath);
    let nlri = data.read_nlri_prefix(&afi, is_add_path)?;
    let path_id = nlri.path_id;
    let entry_count = data.read_u16()?;

    // RIB entries follow the common RIB entry layout with no path identifier
    // (RFC 8050 §4.2); their raw attributes are additional-path enabled when
    // the record uses the ADDPATH subtype.
    validate_rib_afi_entry_frames(data.as_ref(), false, entry_count)?;
    let max_possible = data.remaining() / rib_entry_min_len(false);
    let mut rib_entries = Vec::with_capacity((entry_count as usize).min(max_possible));
    for _ in 0..entry_count {
        let entry = parse_rib_entry_with(data, false, is_add_path, &afi, &safi, nlri)?;
        rib_entries.push(entry);
    }

    Ok(RibGenericEntries {
        sequence_number,
        afi,
        safi,
        nlri,
        path_id,
        rib_entries,
    })
}

impl RibGenericEntries {
    /// Encode a RIB_GENERIC or RIB_GENERIC_ADDPATH body (RFC 6396 §4.3.3,
    /// RFC 8050 §4.2). The NLRI carries the path identifier when present; RIB
    /// entries never carry one in these subtypes.
    pub fn encode(&self) -> Result<Bytes, EncodingError> {
        if self.path_id != self.nlri.path_id {
            return Err(EncodingError::unencodable(
                "TABLE_DUMP_V2 RIB_GENERIC NLRI",
                "the record path identifier disagrees with the NLRI path identifier",
            ));
        }
        if !matches!(self.afi, Afi::Ipv4 | Afi::Ipv6)
            || !matches!(self.safi, Safi::Unicast | Safi::Multicast)
        {
            return Err(EncodingError::unencodable(
                "TABLE_DUMP_V2 RIB_GENERIC family",
                "RIB_GENERIC only supports IPv4/IPv6 Unicast or Multicast",
            ));
        }
        let prefix_afi = match self.afi {
            Afi::Ipv4 => Afi::Ipv4,
            _ => Afi::Ipv6,
        };
        if self.nlri.prefix.addr().is_ipv4() != (prefix_afi == Afi::Ipv4) {
            return Err(EncodingError::unencodable(
                "TABLE_DUMP_V2 RIB_GENERIC NLRI",
                "record AFI does not match the NLRI prefix family",
            ));
        }
        let mut bytes = BytesMut::new();
        bytes.put_u32(self.sequence_number);
        bytes.put_u16(self.afi as u16);
        bytes.put_u8(self.safi as u8);
        bytes.extend(self.nlri.encode());
        let entry_count = self.rib_entries.len();
        check_max("RIB entry count", entry_count, u16::MAX as usize)?;
        bytes.put_u16(entry_count as u16);
        for entry in &self.rib_entries {
            entry.encode_for_rib_type(
                false,
                Some((self.afi, self.safi, &self.nlri)),
                &mut bytes,
            )?;
        }
        Ok(bytes.freeze())
    }
}

/// RIB entry: one prefix per entry
///
///
/// https://datatracker.ietf.org/doc/html/rfc6396#section-4.3.4
/// ```text
///         0                   1                   2                   3
///         0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
///        +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///        |         Peer Index            |
///        +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///        |                         Originated Time                       |
///        +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///        |      Attribute Length         |
///        +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///        |                    BGP Attributes... (variable)
///        +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///
///                           Figure 10: RIB Entries
/// ```
pub fn parse_rib_entry(
    input: &mut Bytes,
    is_add_path: bool,
    afi: &Afi,
    safi: &Safi,
    prefix: NetworkPrefix,
) -> Result<RibEntry, ParserError> {
    parse_rib_entry_with(input, is_add_path, is_add_path, afi, safi, prefix)
}

/// Parse one RIB entry; `entry_add_path` controls the 4-octet Path Identifier
/// field in the common entry header while `attr_add_path` controls whether the
/// entry's raw attributes are decoded as additional-path enabled (they differ
/// for RIB_GENERIC_ADDPATH, RFC 8050 §4.2).
pub(crate) fn parse_rib_entry_with(
    input: &mut Bytes,
    entry_add_path: bool,
    attr_add_path: bool,
    afi: &Afi,
    safi: &Safi,
    prefix: NetworkPrefix,
) -> Result<RibEntry, ParserError> {
    if input.remaining() < 8 {
        // total length - current position less than 16 --
        // meaning less than 16 bytes available to read
        return Err(ParserError::TruncatedMsg("truncated msg".to_string()));
    }

    let peer_index = input.read_u16()?;
    let originated_time = input.read_u32()?;

    let path_id = match entry_add_path {
        true => Some(input.read_u32()?),
        false => None,
    };
    // RIB_*_ADDPATH carries the path identifier in the entry header, not the
    // record prefix; abbreviated MP_REACH copies the record prefix, so attach
    // the entry path id to the prefix context to keep the decoded value complete.
    let entry_prefix = NetworkPrefix::new(prefix.prefix, prefix.path_id.or(path_id));

    let attribute_length = input.read_u16()? as usize;

    input.has_n_remaining(attribute_length)?;
    let attr_data_slice = input.split_to(attribute_length);
    let mut attributes = parse_attributes(
        attr_data_slice,
        &AsnLength::Bits32,
        attr_add_path,
        Some(*afi),
        Some(*safi),
        Some(&[entry_prefix]),
    )?;

    // validate mandatory attributes (RIB entry is always an announcement);
    // NEXT_HOP is required only for the classic IPv4 prefix families.
    let has_standard_nlri = *afi == Afi::Ipv4 && *safi == Safi::Unicast;
    attributes.check_mandatory_attributes(true, has_standard_nlri);

    Ok(RibEntry {
        peer_index,
        originated_time,
        path_id,
        attributes,
    })
}

impl RibAfiEntries {
    pub fn encode(&self) -> Result<Bytes, EncodingError> {
        let mut bytes = BytesMut::new();
        let (afi, safi, is_add_path) = crate::parser::mrt::frame::rib_afi_safi(self.rib_type)
            .ok_or_else(|| {
                EncodingError::unencodable(
                    "TABLE_DUMP_V2 RIB type",
                    format!(
                        "subtype {:?} is not an AFI-specific RIB type",
                        self.rib_type
                    ),
                )
            })?;

        bytes.put_u32(self.sequence_number);
        bytes.extend(self.prefix.encode());

        let entry_count = self.rib_entries.len();
        check_max("RIB entry count", entry_count, u16::MAX as usize)?;
        bytes.put_u16(entry_count as u16);

        for entry in &self.rib_entries {
            entry.encode_for_rib_type(is_add_path, Some((afi, safi, &self.prefix)), &mut bytes)?;
        }

        Ok(bytes.freeze())
    }
}

impl RibEntry {
    /// Encode one RIB entry without the surrounding record context.
    ///
    /// RFC 6396 §4.3.4 abbreviates `MP_REACH_NLRI` using the record family
    /// and outer prefix, and RIB_GENERIC_ADDPATH carries the path identifier
    /// outside the entry; a standalone entry cannot infer that context. Use
    /// [`RibEntry::encode_with_context`] when the entry carries `MP_REACH_NLRI`
    /// or `MP_UNREACH_NLRI` attributes; this method rejects those rather than
    /// emitting bytes that decode differently.
    pub fn encode(&self) -> Result<Bytes, EncodingError> {
        if self.attributes.iter().any(|value| {
            matches!(
                value,
                AttributeValue::MpReachNlri(_) | AttributeValue::MpUnreachNlri(_)
            )
        }) {
            return Err(EncodingError::unencodable(
                "TABLE_DUMP_V2 RIB entry",
                "standalone RibEntry::encode cannot determine the record family and prefix for MP_REACH_NLRI/MP_UNREACH_NLRI; use RibEntry::encode_with_context",
            ));
        }
        let mut bytes = BytesMut::new();
        self.encode_for_rib_type(self.path_id.is_some(), None, &mut bytes)?;
        Ok(bytes.freeze())
    }

    /// Encode one RIB entry with the enclosing record family and outer prefix.
    ///
    /// Use the record's AFI/SAFI and record-level prefix (with its path id when
    /// the RIB subtype carries one in the record NLRI); the entry header path id
    /// is taken from `self.path_id`.
    pub fn encode_with_context(
        &self,
        afi: Afi,
        safi: Safi,
        outer_prefix: &NetworkPrefix,
    ) -> Result<Bytes, EncodingError> {
        let mut bytes = BytesMut::new();
        self.encode_for_rib_type(
            self.path_id.is_some(),
            Some((afi, safi, outer_prefix)),
            &mut bytes,
        )?;
        Ok(bytes.freeze())
    }

    fn encode_for_rib_type(
        &self,
        include_path_id: bool,
        outer: Option<(Afi, Safi, &NetworkPrefix)>,
        bytes: &mut BytesMut,
    ) -> Result<(), EncodingError> {
        let path_id = match (include_path_id, self.path_id) {
            (true, Some(path_id)) => Some(path_id),
            (true, None) => {
                return Err(EncodingError::unencodable(
                    "TABLE_DUMP_V2 RIB entry",
                    "ADD-PATH RIB subtype requires a path identifier on every entry",
                ))
            }
            (false, Some(_)) => {
                return Err(EncodingError::unencodable(
                    "TABLE_DUMP_V2 RIB entry",
                    "path identifier present on a RIB entry whose subtype is not ADD-PATH",
                ))
            }
            (false, None) => None,
        };
        bytes.put_u16(self.peer_index);
        bytes.put_u32(self.originated_time);
        if let Some(path_id) = path_id {
            bytes.put_u32(path_id);
        }
        with_u16_len(bytes, "RIB entry attribute length", |b| {
            let context =
                outer.map(
                    |(afi, safi, prefix)| crate::parser::bgp::attributes::RibMpReachOuter {
                        afi,
                        safi,
                        prefix,
                        entry_path_id: self.path_id,
                    },
                );
            self.attributes.encode_to_rib(AsnLength::Bits32, b, context)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Buf;
    use std::str::FromStr;

    #[test]
    fn test_extract_afi_safi_from_rib_type() {
        use TableDumpV2Type::*;
        let cases = [
            (RibIpv4Unicast, Afi::Ipv4, Safi::Unicast, false),
            (RibIpv4Multicast, Afi::Ipv4, Safi::Multicast, false),
            (RibIpv6Unicast, Afi::Ipv6, Safi::Unicast, false),
            (RibIpv6Multicast, Afi::Ipv6, Safi::Multicast, false),
            (RibIpv4UnicastAddPath, Afi::Ipv4, Safi::Unicast, true),
            (RibIpv4MulticastAddPath, Afi::Ipv4, Safi::Multicast, true),
            (RibIpv6UnicastAddPath, Afi::Ipv6, Safi::Unicast, true),
            (RibIpv6MulticastAddPath, Afi::Ipv6, Safi::Multicast, true),
        ];
        for (rib_type, afi, safi, add_path) in cases {
            assert_eq!(
                extract_afi_safi_from_rib_type(&rib_type).unwrap(),
                (afi, safi, add_path),
                "{rib_type:?}"
            );
        }

        let rib_type = RibGeneric;
        let res = extract_afi_safi_from_rib_type(&rib_type);
        assert!(res.is_err());
    }

    #[test]
    fn test_rib_entry_encode() {
        use crate::models::{AttributeValue, Attributes, Origin};

        let mut attributes = Attributes::default();
        attributes.add_attr(AttributeValue::Origin(Origin::IGP).into());

        let rib_entry = RibEntry {
            peer_index: 1,
            originated_time: 12345,
            path_id: Some(42),
            attributes,
        };

        let mut encoded = rib_entry.encode().unwrap();
        assert_eq!(encoded.read_u16().unwrap(), 1);
        assert_eq!(encoded.read_u32().unwrap(), 12345);
        assert_eq!(encoded.read_u32().unwrap(), 42);
        let attr_len = encoded.read_u16().unwrap() as usize;
        assert_eq!(encoded.remaining(), attr_len);
    }

    #[test]
    fn test_rib_afi_entries_encode_rejects_missing_path_id_for_add_path_type() {
        use crate::models::{AttributeValue, Attributes, Origin};

        let mut attributes = Attributes::default();
        attributes.add_attr(AttributeValue::Origin(Origin::IGP).into());

        let rib = RibAfiEntries {
            rib_type: TableDumpV2Type::RibIpv4UnicastAddPath,
            sequence_number: 7,
            prefix: NetworkPrefix::from_str("10.0.0.0/24").unwrap(),
            rib_entries: vec![RibEntry {
                peer_index: 3,
                originated_time: 12345,
                path_id: None,
                attributes,
            }],
        };

        let err = rib.encode().unwrap_err();
        assert!(
            matches!(
                err,
                EncodingError::Unencodable {
                    field: "TABLE_DUMP_V2 RIB entry",
                    ..
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn test_rib_afi_entries_encode_rejects_path_id_for_non_add_path_type() {
        use crate::models::{AttributeValue, Attributes, Origin};

        let mut attributes = Attributes::default();
        attributes.add_attr(AttributeValue::Origin(Origin::IGP).into());

        let rib = RibAfiEntries {
            rib_type: TableDumpV2Type::RibIpv4Unicast,
            sequence_number: 7,
            prefix: NetworkPrefix::from_str("10.0.0.0/24").unwrap(),
            rib_entries: vec![RibEntry {
                peer_index: 3,
                originated_time: 12345,
                path_id: Some(42),
                attributes,
            }],
        };

        let err = rib.encode().unwrap_err();
        assert!(
            matches!(
                err,
                EncodingError::Unencodable {
                    field: "TABLE_DUMP_V2 RIB entry",
                    ..
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn test_rib_afi_entries_encode_roundtrip_add_path() {
        use crate::models::{AttributeValue, Attributes, Origin};

        let mut attributes = Attributes::default();
        attributes.add_attr(AttributeValue::Origin(Origin::IGP).into());

        let rib = RibAfiEntries {
            rib_type: TableDumpV2Type::RibIpv4UnicastAddPath,
            sequence_number: 7,
            prefix: NetworkPrefix::from_str("10.0.0.0/24").unwrap(),
            rib_entries: vec![RibEntry {
                peer_index: 3,
                originated_time: 12345,
                path_id: Some(42),
                attributes,
            }],
        };

        let encoded = rib.encode().unwrap();
        let parsed = parse_rib_afi_entries(&mut encoded.clone(), rib.rib_type).unwrap();
        assert_eq!(parsed.rib_type, rib.rib_type);
        assert_eq!(parsed.sequence_number, rib.sequence_number);
        assert_eq!(parsed.prefix, rib.prefix);
        assert_eq!(parsed.rib_entries.len(), 1);
        assert_eq!(parsed.rib_entries[0].peer_index, 3);
        assert_eq!(parsed.rib_entries[0].originated_time, 12345);
        assert_eq!(parsed.rib_entries[0].path_id, Some(42));
        assert_eq!(
            parsed.rib_entries[0].attributes.inner,
            rib.rib_entries[0].attributes.inner
        );
    }
}
