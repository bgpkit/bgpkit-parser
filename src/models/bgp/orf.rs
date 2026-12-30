//! Outbound Route Filtering (ORF) entries carried in ROUTE-REFRESH messages.
//!
//! - RFC 5291: ORF capability for BGP-4
//! - RFC 5292: Address-Prefix-Based ORF for BGP-4

use crate::error::ParserError;
use crate::models::{Afi, NetworkPrefix};
use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// ORF entry Action field - RFC 5291 §4 (2 bits).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum OrfAction {
    /// 0: ADD
    Add,
    /// 1: REMOVE
    Remove,
    /// 2: REMOVE-ALL
    RemoveAll,
}

/// ORF entry Match field - RFC 5291 §4 (1 bit).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum OrfMatch {
    /// 0: PERMIT
    Permit,
    /// 1: DENY
    Deny,
}

/// Type-specific part of one ORF entry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum RouteRefreshOrfValue {
    /// Address Prefix ORF entry - RFC 5292 §3 (ORF-Type 64).
    AddressPrefix {
        /// Relative ordering of the entry among all Address Prefix ORF entries
        sequence: u32,
        /// Minimum matching prefix length (0 = unspecified)
        min_len: u8,
        /// Maximum matching prefix length (0 = unspecified)
        max_len: u8,
        /// Prefix length in bits
        length: u8,
        /// Decoded prefix with trailing bits masked off
        prefix: NetworkPrefix,
    },
    /// REMOVE-ALL entries consist of only the common part (RFC 5291 §4).
    None,
    /// Type-specific bytes for an ORF-Type without a modeled decoder.
    Raw(Vec<u8>),
}

/// One ORF entry of a ROUTE-REFRESH message (RFC 5291 §4).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RouteRefreshOrfEntry {
    pub action: OrfAction,
    pub match_type: OrfMatch,
    /// Reserved 5-bit field, set to 0 on transmit and ignored on receipt.
    pub reserved: u8,
    pub value: RouteRefreshOrfValue,
}

/// One ORF block, grouping entries that share an ORF-Type (RFC 5291 §4).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RouteRefreshOrfBlock {
    /// ORF-Type (64 = Address Prefix ORF, RFC 5292 §3)
    pub orf_type: u8,
    /// Decoded entries for modeled ORF types
    pub entries: Vec<RouteRefreshOrfEntry>,
    /// Opaque entry bytes for ORF types without a modeled decoder
    pub raw_entries: Vec<u8>,
}

/// ORF data carried in the trailing bytes of a ROUTE-REFRESH message
/// (RFC 5291 §4).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RouteRefreshOrf {
    /// When-to-refresh: 0x01 IMMEDIATE, 0x02 DEFER
    pub when_to_refresh: u8,
    /// One or more ORFs grouped by ORF-Type
    pub orf_blocks: Vec<RouteRefreshOrfBlock>,
}

pub(crate) fn parse_route_refresh_orfs(
    data: &[u8],
    afi: u16,
) -> Result<Option<RouteRefreshOrf>, ParserError> {
    if data.is_empty() {
        return Ok(None);
    }
    let when_to_refresh = data[0];
    if !matches!(when_to_refresh, 0x01 | 0x02) {
        return Err(ParserError::ParseError(format!(
            "invalid ROUTE-REFRESH When-to-refresh value 0x{when_to_refresh:02x}"
        )));
    }
    let mut rest = &data[1..];
    if rest.is_empty() {
        return Err(ParserError::ParseError(
            "ROUTE-REFRESH ORF data carries no ORF blocks".to_string(),
        ));
    }
    let mut orf_blocks = Vec::new();
    while !rest.is_empty() {
        if rest.len() < 3 {
            return Err(ParserError::TruncatedMsg(
                "truncated ROUTE-REFRESH ORF block header".to_string(),
            ));
        }
        let orf_type = rest[0];
        let entries_len = usize::from(u16::from_be_bytes([rest[1], rest[2]]));
        if entries_len == 0 {
            return Err(ParserError::ParseError(
                "ROUTE-REFRESH ORF block has no entries".to_string(),
            ));
        }
        if rest.len() < 3 + entries_len {
            return Err(ParserError::TruncatedMsg(
                "truncated ROUTE-REFRESH ORF entries".to_string(),
            ));
        }
        let entry_bytes = &rest[3..3 + entries_len];
        rest = &rest[3 + entries_len..];
        if orf_type == 64 {
            // Only the modeled Address Prefix ORF needs a known AFI; opaque
            // ORF types stay raw for any AFI value.
            let afi = Afi::try_from(afi).map_err(|_| {
                ParserError::Unsupported(format!("Address Prefix ORF is not modeled for AFI {afi}"))
            })?;
            let entries = parse_address_prefix_orfs(entry_bytes, afi)?;
            orf_blocks.push(RouteRefreshOrfBlock {
                orf_type,
                entries,
                raw_entries: Vec::new(),
            });
        } else {
            orf_blocks.push(RouteRefreshOrfBlock {
                orf_type,
                entries: Vec::new(),
                raw_entries: entry_bytes.to_vec(),
            });
        }
    }
    Ok(Some(RouteRefreshOrf {
        when_to_refresh,
        orf_blocks,
    }))
}

fn parse_address_prefix_orfs(
    mut rest: &[u8],
    afi: Afi,
) -> Result<Vec<RouteRefreshOrfEntry>, ParserError> {
    let max_bits = match afi {
        Afi::Ipv4 => 32usize,
        Afi::Ipv6 => 128usize,
        _ => {
            return Err(ParserError::Unsupported(format!(
                "Address Prefix ORF is not modeled for AFI {afi:?}"
            )))
        }
    };
    let mut entries = Vec::new();
    while !rest.is_empty() {
        let first = rest[0];
        rest = &rest[1..];
        let action = match first >> 6 {
            0 => OrfAction::Add,
            1 => OrfAction::Remove,
            2 => OrfAction::RemoveAll,
            _ => {
                return Err(ParserError::ParseError(format!(
                    "invalid ORF Action value 3 in entry byte 0x{first:02x}"
                )))
            }
        };
        let match_type = if (first >> 5) & 1 == 0 {
            OrfMatch::Permit
        } else {
            OrfMatch::Deny
        };
        let reserved = first & 0x1f;
        if action == OrfAction::RemoveAll {
            entries.push(RouteRefreshOrfEntry {
                action,
                match_type,
                reserved,
                value: RouteRefreshOrfValue::None,
            });
            continue;
        }
        // Address Prefix ORF type-specific part: Sequence (4), Minlen (1),
        // Maxlen (1), Length (1), Prefix (ceil(Length / 8) octets).
        if rest.len() < 7 {
            return Err(ParserError::TruncatedMsg(
                "truncated Address Prefix ORF entry".to_string(),
            ));
        }
        let sequence = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
        let min_len = rest[4];
        let max_len = rest[5];
        let length = rest[6];
        if usize::from(length) > max_bits {
            return Err(ParserError::InvalidPrefix);
        }
        // RFC 5292 §2: 0 <= Length < Minlen <= Maxlen, omitting a test when the
        // corresponding field is unspecified (0). A Maxlen above the AFI host
        // length is reported by validation as a warning, not rejected here.
        if min_len != 0 && length >= min_len {
            return Err(ParserError::ParseError(format!(
                "Address Prefix ORF Length {length} is not below Minlen {min_len} (RFC 5292 §2)"
            )));
        }
        if max_len != 0 && length >= max_len {
            return Err(ParserError::ParseError(format!(
                "Address Prefix ORF Length {length} is not below Maxlen {max_len} (RFC 5292 §2)"
            )));
        }
        if min_len != 0 && max_len != 0 && min_len > max_len {
            return Err(ParserError::ParseError(format!(
                "Address Prefix ORF Minlen {min_len} exceeds Maxlen {max_len} (RFC 5292 §2)"
            )));
        }
        let prefix_bytes = usize::from(length).div_ceil(8);
        if rest.len() < 7 + prefix_bytes {
            return Err(ParserError::TruncatedMsg(
                "truncated Address Prefix ORF prefix".to_string(),
            ));
        }
        let prefix = decode_orf_prefix(afi, &rest[7..7 + prefix_bytes], length)?;
        rest = &rest[7 + prefix_bytes..];
        entries.push(RouteRefreshOrfEntry {
            action,
            match_type,
            reserved,
            value: RouteRefreshOrfValue::AddressPrefix {
                sequence,
                min_len,
                max_len,
                length,
                prefix,
            },
        });
    }
    Ok(entries)
}

/// Decode an Address Prefix ORF Prefix field.
///
/// RFC 5292 §3: the field carries the prefix followed by enough trailing bits
/// to reach an octet boundary, and the value of the trailing bits is
/// irrelevant. They are masked off so the decoded prefix is identical for any
/// padding pattern.
fn decode_orf_prefix(afi: Afi, data: &[u8], bit_len: u8) -> Result<NetworkPrefix, ParserError> {
    let ip: IpAddr = match afi {
        Afi::Ipv4 => {
            let mut octets = [0u8; 4];
            let copy_len = data.len().min(4);
            octets[..copy_len].copy_from_slice(&data[..copy_len]);
            mask_trailing_bits(&mut octets, bit_len);
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        Afi::Ipv6 => {
            let mut octets = [0u8; 16];
            let copy_len = data.len().min(16);
            octets[..copy_len].copy_from_slice(&data[..copy_len]);
            mask_trailing_bits(&mut octets, bit_len);
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => return Err(ParserError::InvalidPrefix),
    };
    let prefix = IpNet::new(ip, bit_len).map_err(|_| ParserError::InvalidPrefix)?;
    Ok(NetworkPrefix::new(prefix, None))
}

fn mask_trailing_bits(octets: &mut [u8], bit_len: u8) {
    let bit_len = usize::from(bit_len);
    for (index, octet) in octets.iter_mut().enumerate() {
        let bits_before = index * 8;
        if bits_before >= bit_len {
            *octet = 0;
        } else if bits_before + 8 > bit_len {
            let keep = bit_len - bits_before;
            *octet &= 0xFFu8 << (8 - keep);
        }
    }
}
