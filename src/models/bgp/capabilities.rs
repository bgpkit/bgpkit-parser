#[cfg(feature = "parser")]
use super::CapabilityValue;
use crate::error::ParserError;
use crate::models::network::{Afi, Safi};
#[cfg(feature = "parser")]
use crate::parser::ReadUtils;
#[cfg(feature = "parser")]
use bytes::{BufMut, Bytes, BytesMut};

/// Map an unknown AFI/Synchronization value inside a capability to
/// `ParserError::Unsupported` so the capability stays raw without being
/// reported as malformed (unknown values may be valid on the wire).
#[cfg(feature = "parser")]
fn cap_afi(data: &mut Bytes) -> Result<Afi, ParserError> {
    let value = data.read_u16()?;
    Afi::try_from(value)
        .map_err(|_| ParserError::Unsupported(format!("unsupported AFI {value} in capability")))
}

#[cfg(feature = "parser")]
fn cap_safi(value: u8) -> Result<Safi, ParserError> {
    Safi::try_from(value)
        .map_err(|_| ParserError::Unsupported(format!("unsupported SAFI {value} in capability")))
}

/// Whether a recognized capability kept raw because typed decoding failed is
/// actually malformed. Unknown AFI/SAFI (or role) values re-parse with
/// `ParserError::Unsupported` and are not malformed.
#[cfg(not(feature = "parser"))]
pub(crate) fn capability_raw_is_malformed(_code: u8, _data: &[u8]) -> bool {
    false
}

/// Parse one recognized capability value from its raw bytes. Returns `None`
/// for unrecognized capability codes without copying the value. Shared by the
/// OPEN message walker and the raw-capability malformedness check.
#[cfg(feature = "parser")]
pub(crate) fn parse_known_capability(
    code: u8,
    data: &[u8],
) -> Option<Result<CapabilityValue, ParserError>> {
    if !matches!(code, 1 | 2 | 5 | 6 | 7 | 9 | 64 | 65 | 69 | 70 | 71) {
        return None;
    }
    let data = Bytes::copy_from_slice(data);
    let parsed = match code {
        1 => MultiprotocolExtensionsCapability::parse(data)
            .map(CapabilityValue::MultiprotocolExtensions),
        2 => RouteRefreshCapability::parse(data).map(CapabilityValue::RouteRefresh),
        5 => ExtendedNextHopCapability::parse(data).map(CapabilityValue::ExtendedNextHop),
        6 => BgpExtendedMessageCapability::parse(data).map(CapabilityValue::BgpExtendedMessage),
        7 => BgpsecCapability::parse(data).map(CapabilityValue::Bgpsec),
        9 => BgpRoleCapability::parse(data).map(CapabilityValue::BgpRole),
        64 => GracefulRestartCapability::parse(data).map(CapabilityValue::GracefulRestart),
        65 => FourOctetAsCapability::parse(data).map(CapabilityValue::FourOctetAs),
        69 => AddPathCapability::parse(data).map(CapabilityValue::AddPath),
        70 => {
            EnhancedRouteRefreshCapability::parse(data).map(CapabilityValue::EnhancedRouteRefresh)
        }
        71 => LongLivedGracefulRestartCapability::parse(data)
            .map(CapabilityValue::LongLivedGracefulRestart),
        _ => return None,
    };
    Some(parsed)
}

#[cfg(feature = "parser")]
pub(crate) fn capability_raw_is_malformed(code: u8, data: &[u8]) -> bool {
    match parse_known_capability(code, data) {
        Some(Ok(_)) | Some(Err(ParserError::Unsupported(_))) | None => false,
        Some(Err(_)) => true,
    }
}

use num_enum::{FromPrimitive, IntoPrimitive};
#[cfg(feature = "parser")]
use zerocopy::big_endian::{U16, U32};
#[cfg(feature = "parser")]
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

/// On-wire Multiprotocol Extensions capability layout (4 bytes).
#[cfg(feature = "parser")]
#[derive(IntoBytes, FromBytes, KnownLayout, Immutable)]
#[repr(C)]
struct RawMultiprotocolExtensions {
    afi: U16,
    reserved: u8,
    safi: u8,
}

/// On-wire 4-octet AS capability layout (4 bytes).
#[cfg(feature = "parser")]
#[derive(IntoBytes, FromBytes, KnownLayout, Immutable)]
#[repr(C)]
struct RawFourOctetAs {
    asn: U32,
}

#[allow(non_camel_case_types)]
#[derive(Debug, FromPrimitive, IntoPrimitive, PartialEq, Eq, Hash, Copy, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(u8)]
pub enum BgpCapabilityType {
    MULTIPROTOCOL_EXTENSIONS_FOR_BGP_4 = 1,
    ROUTE_REFRESH_CAPABILITY_FOR_BGP_4 = 2,
    OUTBOUND_ROUTE_FILTERING_CAPABILITY = 3,
    EXTENDED_NEXT_HOP_ENCODING = 5,
    BGP_EXTENDED_MESSAGE = 6,
    BGPSEC_CAPABILITY = 7,
    MULTIPLE_LABELS_CAPABILITY = 8,
    BGP_ROLE = 9,
    GRACEFUL_RESTART_CAPABILITY = 64,
    SUPPORT_FOR_4_OCTET_AS_NUMBER_CAPABILITY = 65,
    SUPPORT_FOR_DYNAMIC_CAPABILITY = 67,
    MULTISESSION_BGP_CAPABILITY = 68,
    ADD_PATH_CAPABILITY = 69,
    ENHANCED_ROUTE_REFRESH_CAPABILITY = 70,
    LONG_LIVED_GRACEFUL_RESTART_CAPABILITY = 71,
    ROUTING_POLICY_DISTRIBUTION = 72,
    FQDN_CAPABILITY = 73,

    /// Catch-all type for any deprecated, unassigned, or reserved codes
    #[num_enum(catch_all)]
    Unknown(u8),
}

impl BgpCapabilityType {
    pub const fn is_deprecated(&self) -> bool {
        matches!(
            self,
            BgpCapabilityType::Unknown(4 | 66 | 128 | 129 | 130 | 131 | 184 | 185)
        )
    }

    pub const fn is_reserved(&self) -> bool {
        matches!(self, BgpCapabilityType::Unknown(0 | 255))
    }

    pub const fn is_reserved_for_experimental_use(&self) -> bool {
        matches!(self, BgpCapabilityType::Unknown(239..=254))
    }
}

/// Extended Next Hop capability entry - RFC 8950, Section 3
/// Represents a single <NLRI AFI, NLRI SAFI, NextHop AFI> triple
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ExtendedNextHopEntry {
    /// Address Family Identifier for NLRI (typically AFI=1 for IPv4)
    pub nlri_afi: Afi,
    /// Subsequent Address Family Identifier for NLRI (1, 2, 4, 128, 129 per RFC 8950)
    pub nlri_safi: Safi,
    /// Address Family Identifier for Next Hop (typically AFI=2 for IPv6)  
    pub nexthop_afi: Afi,
}

/// Extended Next Hop capability - RFC 8950, Section 3
/// Contains a list of supported NLRI/NextHop AFI/SAFI combinations
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ExtendedNextHopCapability {
    /// List of supported AFI/SAFI combinations for extended next hop encoding
    pub entries: Vec<ExtendedNextHopEntry>,
}

impl ExtendedNextHopCapability {
    /// Create a new Extended Next Hop capability with the given entries
    pub fn new(entries: Vec<ExtendedNextHopEntry>) -> Self {
        Self { entries }
    }

    /// Check if this capability supports a specific NLRI AFI/SAFI with NextHop AFI combination
    pub fn supports(&self, nlri_afi: Afi, nlri_safi: Safi, nexthop_afi: Afi) -> bool {
        self.entries.iter().any(|entry| {
            entry.nlri_afi == nlri_afi
                && entry.nlri_safi == nlri_safi
                && entry.nexthop_afi == nexthop_afi
        })
    }

    /// Get all supported NLRI AFI/SAFI combinations for a given NextHop AFI
    pub fn supported_nlri_for_nexthop(&self, nexthop_afi: Afi) -> Vec<(Afi, Safi)> {
        self.entries
            .iter()
            .filter(|entry| entry.nexthop_afi == nexthop_afi)
            .map(|entry| (entry.nlri_afi, entry.nlri_safi))
            .collect()
    }

    /// Parse Extended Next Hop capability from raw bytes - RFC 8950, Section 3
    ///
    /// Format: Series of 6-byte entries, each containing:
    /// - NLRI AFI (2 bytes)
    /// - NLRI SAFI (2 bytes)
    /// - NextHop AFI (2 bytes)
    #[cfg(feature = "parser")]
    pub fn parse(mut data: Bytes) -> Result<Self, ParserError> {
        let mut entries = Vec::new();

        // Each entry is 6 bytes (2 + 2 + 2)
        if !data.len().is_multiple_of(6) {
            return Err(ParserError::ParseError(format!(
                "Extended Next Hop capability length {} is not divisible by 6",
                data.len()
            )));
        }

        let mut unsupported = false;
        while data.len() >= 6 {
            // Validate the structure of EVERY tuple before an unmodeled
            // AFI/SAFI turns the whole capability into Unsupported.
            let nlri_afi_u16 = data.read_u16()?;
            // SAFI is encoded as 2 bytes in capability (RFC 8950 §3); the
            // modeled SAFI values fit the low octet, the high octet must be 0.
            let nlri_safi_u16 = data.read_u16()?;
            if nlri_safi_u16 > u8::MAX as u16 {
                return Err(ParserError::ParseError(format!(
                    "Extended Next Hop capability NLRI SAFI {} exceeds 255",
                    nlri_safi_u16
                )));
            }
            let nexthop_afi_u16 = data.read_u16()?;
            let nlri_afi = Afi::try_from(nlri_afi_u16).ok();
            let nlri_safi = Safi::try_from(nlri_safi_u16 as u8).ok();
            let nexthop_afi = Afi::try_from(nexthop_afi_u16).ok();
            match (nlri_afi, nlri_safi, nexthop_afi) {
                (Some(nlri_afi), Some(nlri_safi), Some(nexthop_afi)) => {
                    entries.push(ExtendedNextHopEntry {
                        nlri_afi,
                        nlri_safi,
                        nexthop_afi,
                    });
                }
                _ => unsupported = true,
            }
        }

        if unsupported {
            return Err(ParserError::Unsupported(
                "Extended Next Hop capability uses an unmodeled AFI/SAFI".to_string(),
            ));
        }
        Ok(ExtendedNextHopCapability::new(entries))
    }

    /// Encode Extended Next Hop capability to raw bytes - RFC 8950, Section 3
    #[cfg(feature = "parser")]
    pub fn encode(&self) -> Bytes {
        let mut bytes = BytesMut::with_capacity(self.entries.len() * 6);

        for entry in &self.entries {
            bytes.put_u16(entry.nlri_afi as u16); // NLRI AFI (2 bytes)
            bytes.put_u16(entry.nlri_safi as u8 as u16); // NLRI SAFI (2 bytes in capability, but SAFI is u8)
            bytes.put_u16(entry.nexthop_afi as u16); // NextHop AFI (2 bytes)
        }

        bytes.freeze()
    }
}

/// Multiprotocol Extensions capability entry - RFC 2858, Section 7
/// Represents a single <AFI, SAFI> combination
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MultiprotocolExtensionsCapability {
    /// Address Family Identifier
    pub afi: Afi,
    /// Subsequent Address Family Identifier
    pub safi: Safi,
}

impl MultiprotocolExtensionsCapability {
    /// Create a new Multiprotocol Extensions capability
    pub fn new(afi: Afi, safi: Safi) -> Self {
        Self { afi, safi }
    }

    /// Parse Multiprotocol Extensions capability from raw bytes - RFC 2858, Section 7
    ///
    /// Format: 4 bytes total
    /// - AFI (2 bytes)
    /// - Reserved (1 byte) - should be 0
    /// - SAFI (1 byte)
    #[cfg(feature = "parser")]
    pub fn parse(data: Bytes) -> Result<Self, ParserError> {
        let raw = RawMultiprotocolExtensions::ref_from_bytes(&data).map_err(|_| {
            ParserError::ParseError(format!(
                "Multiprotocol Extensions capability length {} is not 4",
                data.len()
            ))
        })?;

        let afi = Afi::try_from(raw.afi.get()).map_err(|_| {
            ParserError::Unsupported(format!(
                "unsupported AFI {} in Multiprotocol Extensions capability",
                raw.afi.get()
            ))
        })?;
        let safi = cap_safi(raw.safi)?;

        Ok(MultiprotocolExtensionsCapability::new(afi, safi))
    }

    /// Encode Multiprotocol Extensions capability to raw bytes - RFC 2858, Section 7
    #[cfg(feature = "parser")]
    pub fn encode(&self) -> Bytes {
        let raw = RawMultiprotocolExtensions {
            afi: U16::new(self.afi as u16),
            reserved: 0,
            safi: self.safi as u8,
        };
        Bytes::copy_from_slice(raw.as_bytes())
    }
}

/// Graceful Restart capability - RFC 4724
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct GracefulRestartCapability {
    /// Restart state flag - indicates BGP speaker has restarted
    pub restart_state: bool,
    /// Notification flag (N bit) - RFC 8538 §4.2: the speaker is willing to
    /// receive and send NOTIFICATION messages with the Hard Reset subcode.
    #[cfg_attr(feature = "serde", serde(default))]
    pub n_bit: bool,
    /// Restart time in seconds
    pub restart_time: u16,
    /// List of address families that support Graceful Restart
    pub address_families: Vec<GracefulRestartAddressFamily>,
}

/// Address family entry for Graceful Restart capability - RFC 4724
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct GracefulRestartAddressFamily {
    /// Address Family Identifier
    pub afi: Afi,
    /// Subsequent Address Family Identifier
    pub safi: Safi,
    /// Forwarding state preserved flag
    pub forwarding_state: bool,
}

impl GracefulRestartCapability {
    /// Create a new Graceful Restart capability with the N bit cleared.
    pub fn new(
        restart_state: bool,
        restart_time: u16,
        address_families: Vec<GracefulRestartAddressFamily>,
    ) -> Self {
        Self {
            restart_state,
            n_bit: false,
            restart_time,
            address_families,
        }
    }

    /// Set the RFC 8538 Notification (N) flag on this capability.
    pub fn with_n_bit(mut self, n_bit: bool) -> Self {
        self.n_bit = n_bit;
        self
    }

    /// Parse Graceful Restart capability from raw bytes - RFC 4724
    ///
    /// Format:
    /// - Restart Flags (4 bits) + Restart Time (12 bits) = 2 bytes total
    /// - Followed by 0 or more address family entries (4 bytes each)
    #[cfg(feature = "parser")]
    pub fn parse(mut data: Bytes) -> Result<Self, ParserError> {
        if data.len() < 2 {
            return Err(ParserError::ParseError(format!(
                "Graceful Restart capability length {} is less than minimum 2 bytes",
                data.len()
            )));
        }

        // Parse restart flags and time (16 bits total): bit 0 (0x8000) is the
        // R flag, bit 1 (0x4000) is the RFC 8538 N flag, bits 2-3 are unassigned
        // and ignored, and the low 12 bits hold the Restart Time.
        let restart_flags_and_time = data.read_u16()?;
        let restart_state = (restart_flags_and_time & 0x8000) != 0;
        let n_bit = (restart_flags_and_time & 0x4000) != 0;
        let restart_time = restart_flags_and_time & 0x0FFF; // Lower 12 bits

        let mut address_families = Vec::new();

        // Parse address family entries (4 bytes each)
        if !data.len().is_multiple_of(4) {
            return Err(ParserError::ParseError(format!(
                "Graceful Restart capability remaining length {} is not divisible by 4",
                data.len()
            )));
        }

        while data.len() >= 4 {
            let afi = cap_afi(&mut data)?;
            let safi_u8 = data.read_u8()?;
            let safi = cap_safi(safi_u8)?;
            let flags = data.read_u8()?;
            let forwarding_state = (flags & 0x80) != 0; // Most significant bit

            address_families.push(GracefulRestartAddressFamily {
                afi,
                safi,
                forwarding_state,
            });
        }

        Ok(
            GracefulRestartCapability::new(restart_state, restart_time, address_families)
                .with_n_bit(n_bit),
        )
    }

    /// Encode Graceful Restart capability to raw bytes - RFC 4724
    #[cfg(feature = "parser")]
    pub fn encode(&self) -> Bytes {
        let mut bytes = BytesMut::with_capacity(2 + self.address_families.len() * 4);

        // Encode restart flags and time
        let mut restart_flags_and_time = self.restart_time & 0x0FFF;
        if self.restart_state {
            restart_flags_and_time |= 0x8000;
        }
        if self.n_bit {
            restart_flags_and_time |= 0x4000;
        }
        bytes.put_u16(restart_flags_and_time);

        // Encode address family entries
        for af in &self.address_families {
            bytes.put_u16(af.afi as u16); // AFI (2 bytes)
            bytes.put_u8(af.safi as u8); // SAFI (1 byte)
            let flags = if af.forwarding_state { 0x80 } else { 0x00 };
            bytes.put_u8(flags); // Flags (1 byte)
        }

        bytes.freeze()
    }
}

/// Long-Lived Graceful Restart capability - RFC 9494 §3.1
///
/// The capability value is a sequence of zero or more 7-octet tuples:
/// `<AFI, SAFI, Flags, LLST>` where LLST is a 24-bit Long-Lived Stale Time in
/// seconds and only the most significant Flags bit (the F bit) is defined.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct LongLivedGracefulRestartCapability {
    /// Per-family LLGR tuples in wire order
    pub address_families: Vec<LongLivedGracefulRestartAddressFamily>,
}

/// One `<AFI, SAFI, Flags, LLST>` tuple of the Long-Lived Graceful Restart
/// capability - RFC 9494 §3.1
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct LongLivedGracefulRestartAddressFamily {
    /// Address Family Identifier
    pub afi: Afi,
    /// Subsequent Address Family Identifier
    pub safi: Safi,
    /// F bit: state for this family was preserved during the previous restart
    pub forwarding_preserved: bool,
    /// Long-Lived Stale Time in seconds (24-bit)
    pub llst: u32,
}

impl LongLivedGracefulRestartCapability {
    /// Create a new Long-Lived Graceful Restart capability.
    pub fn new(address_families: Vec<LongLivedGracefulRestartAddressFamily>) -> Self {
        Self { address_families }
    }

    /// Parse the LLGR capability value - RFC 9494 §3.1.
    ///
    /// Each tuple is 7 octets: AFI (2), SAFI (1), Flags (1), LLST (3). The
    /// reserved Flags bits are ignored on receipt (RFC 9494 §3.1).
    #[cfg(feature = "parser")]
    pub fn parse(mut data: Bytes) -> Result<Self, ParserError> {
        if !data.len().is_multiple_of(7) {
            return Err(ParserError::ParseError(format!(
                "Long-Lived Graceful Restart capability length {} is not divisible by 7",
                data.len()
            )));
        }
        let mut address_families = Vec::with_capacity(data.len() / 7);
        while data.len() >= 7 {
            let afi = cap_afi(&mut data)?;
            let safi_u8 = data.read_u8()?;
            let safi = cap_safi(safi_u8)?;
            let flags = data.read_u8()?;
            let llst = data.read_u24()?;
            address_families.push(LongLivedGracefulRestartAddressFamily {
                afi,
                safi,
                forwarding_preserved: (flags & 0x80) != 0,
                llst,
            });
        }
        Ok(Self::new(address_families))
    }

    /// Encode the LLGR capability value - RFC 9494 §3.1.
    ///
    /// Reserved Flags bits are written as zero.
    #[cfg(feature = "parser")]
    pub fn encode(&self) -> Bytes {
        let mut bytes = BytesMut::with_capacity(self.address_families.len() * 7);
        for af in &self.address_families {
            bytes.put_u16(af.afi as u16);
            bytes.put_u8(af.safi as u8);
            bytes.put_u8(if af.forwarding_preserved { 0x80 } else { 0 });
            let llst = af.llst & 0x00FF_FFFF;
            bytes.put_u8((llst >> 16) as u8);
            bytes.put_u8((llst >> 8) as u8);
            bytes.put_u8(llst as u8);
        }
        bytes.freeze()
    }
}

/// ADD-PATH capability - RFC 7911
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AddPathCapability {
    /// List of address families and their send/receive modes
    pub address_families: Vec<AddPathAddressFamily>,
}

/// Address family entry for ADD-PATH capability - RFC 7911
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AddPathAddressFamily {
    /// Address Family Identifier
    pub afi: Afi,
    /// Subsequent Address Family Identifier
    pub safi: Safi,
    /// Send/Receive mode
    pub send_receive: AddPathSendReceive,
}

/// Send/Receive mode for ADD-PATH capability - RFC 7911
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum AddPathSendReceive {
    /// Can receive multiple paths (value 1)
    Receive = 1,
    /// Can send multiple paths (value 2)
    Send = 2,
    /// Can both send and receive multiple paths (value 3)
    SendReceive = 3,
}

impl TryFrom<u8> for AddPathSendReceive {
    type Error = ParserError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(AddPathSendReceive::Receive),
            2 => Ok(AddPathSendReceive::Send),
            3 => Ok(AddPathSendReceive::SendReceive),
            _ => Err(ParserError::ParseError(format!(
                "Invalid ADD-PATH Send/Receive value: {}",
                value
            ))),
        }
    }
}

impl AddPathCapability {
    /// Create a new ADD-PATH capability
    pub fn new(address_families: Vec<AddPathAddressFamily>) -> Self {
        Self { address_families }
    }

    /// Parse ADD-PATH capability from raw bytes - RFC 7911
    ///
    /// Format: Series of 4-byte entries, each containing:
    /// - AFI (2 bytes)
    /// - SAFI (1 byte)
    /// - Send/Receive (1 byte)
    #[cfg(feature = "parser")]
    pub fn parse(mut data: Bytes) -> Result<Self, ParserError> {
        let mut address_families = Vec::new();

        // Each entry is 4 bytes (2 + 1 + 1)
        if !data.len().is_multiple_of(4) {
            return Err(ParserError::ParseError(format!(
                "ADD-PATH capability length {} is not divisible by 4",
                data.len()
            )));
        }

        let mut unsupported = false;
        while data.len() >= 4 {
            // Validate the Send/Receive field of EVERY tuple before an
            // unmodeled AFI/SAFI turns the whole capability into Unsupported.
            let afi_u16 = data.read_u16()?;
            let safi_u8 = data.read_u8()?;
            let send_receive_u8 = data.read_u8()?;
            let send_receive = match AddPathSendReceive::try_from(send_receive_u8) {
                Ok(value) => value,
                // RFC 7911 §4: an unrecognized Send/Receive value makes the
                // capability treated as not understood and ignored, not a
                // malformed capability that resets the session.
                Err(_) => {
                    return Err(ParserError::Unsupported(format!(
                        "ADD-PATH capability uses unrecognized Send/Receive value {send_receive_u8}"
                    )));
                }
            };
            let afi = Afi::try_from(afi_u16).ok();
            let safi = Safi::try_from(safi_u8).ok();
            match (afi, safi) {
                (Some(afi), Some(safi)) => {
                    address_families.push(AddPathAddressFamily {
                        afi,
                        safi,
                        send_receive,
                    });
                }
                _ => unsupported = true,
            }
        }

        if unsupported {
            return Err(ParserError::Unsupported(
                "ADD-PATH capability uses an unmodeled AFI/SAFI".to_string(),
            ));
        }
        Ok(AddPathCapability::new(address_families))
    }

    /// Encode ADD-PATH capability to raw bytes - RFC 7911
    #[cfg(feature = "parser")]
    pub fn encode(&self) -> Bytes {
        let mut bytes = BytesMut::with_capacity(self.address_families.len() * 4);

        for af in &self.address_families {
            bytes.put_u16(af.afi as u16); // AFI (2 bytes)
            bytes.put_u8(af.safi as u8); // SAFI (1 byte)
            bytes.put_u8(af.send_receive as u8); // Send/Receive (1 byte)
        }

        bytes.freeze()
    }
}

/// Route Refresh capability - RFC 2918
/// This capability has no parameters, it's just a flag indicating support
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RouteRefreshCapability;

impl RouteRefreshCapability {
    /// Create a new Route Refresh capability
    pub fn new() -> Self {
        Self
    }

    /// Parse Route Refresh capability from raw bytes - RFC 2918
    /// This capability has length 0, so data should be empty
    #[cfg(feature = "parser")]
    pub fn parse(data: Bytes) -> Result<Self, ParserError> {
        if !data.is_empty() {
            return Err(ParserError::ParseError(format!(
                "Route Refresh capability should have length 0, got {}",
                data.len()
            )));
        }
        Ok(RouteRefreshCapability::new())
    }

    /// Encode Route Refresh capability to raw bytes - RFC 2918
    /// Always returns empty bytes since this capability has no parameters
    #[cfg(feature = "parser")]
    pub fn encode(&self) -> Bytes {
        Bytes::new()
    }
}

impl Default for RouteRefreshCapability {
    fn default() -> Self {
        Self::new()
    }
}

/// Enhanced Route Refresh capability - RFC 7313 §3.1
///
/// The Capability Length field of this capability is zero: the capability is
/// present or absent and carries no value.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct EnhancedRouteRefreshCapability;

impl EnhancedRouteRefreshCapability {
    /// Create a new Enhanced Route Refresh capability.
    pub fn new() -> Self {
        Self
    }

    /// Parse Enhanced Route Refresh capability from raw bytes - RFC 7313 §3.1.
    #[cfg(feature = "parser")]
    pub fn parse(data: Bytes) -> Result<Self, ParserError> {
        if !data.is_empty() {
            return Err(ParserError::ParseError(format!(
                "Enhanced Route Refresh capability should have length 0, got {}",
                data.len()
            )));
        }
        Ok(EnhancedRouteRefreshCapability::new())
    }

    /// Encode Enhanced Route Refresh capability to raw bytes - RFC 7313 §3.1.
    #[cfg(feature = "parser")]
    pub fn encode(&self) -> Bytes {
        Bytes::new()
    }
}

impl Default for EnhancedRouteRefreshCapability {
    fn default() -> Self {
        Self::new()
    }
}

/// BGP Extended Message capability - RFC 8654
/// This capability has no parameters, it's just a flag indicating support for extended messages
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BgpExtendedMessageCapability;

impl BgpExtendedMessageCapability {
    /// Create a new BGP Extended Message capability
    pub fn new() -> Self {
        Self
    }

    /// Parse BGP Extended Message capability from raw bytes - RFC 8654
    /// This capability has length 0, so data should be empty
    #[cfg(feature = "parser")]
    pub fn parse(data: Bytes) -> Result<Self, ParserError> {
        if !data.is_empty() {
            return Err(ParserError::ParseError(format!(
                "BGP Extended Message capability should have length 0, got {}",
                data.len()
            )));
        }
        Ok(BgpExtendedMessageCapability::new())
    }

    /// Encode BGP Extended Message capability to raw bytes - RFC 8654
    /// Always returns empty bytes since this capability has no parameters
    #[cfg(feature = "parser")]
    pub fn encode(&self) -> Bytes {
        Bytes::new()
    }
}

impl Default for BgpExtendedMessageCapability {
    fn default() -> Self {
        Self::new()
    }
}

/// 4-octet AS number capability - RFC 6793
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct FourOctetAsCapability {
    /// The 4-octet AS number of the BGP speaker
    pub asn: u32,
}

impl FourOctetAsCapability {
    /// Create a new 4-octet AS capability
    pub fn new(asn: u32) -> Self {
        Self { asn }
    }

    /// Parse 4-octet AS capability from raw bytes - RFC 6793
    /// Format: 4 bytes containing the AS number
    #[cfg(feature = "parser")]
    pub fn parse(data: Bytes) -> Result<Self, ParserError> {
        let raw = RawFourOctetAs::ref_from_bytes(&data).map_err(|_| {
            ParserError::ParseError(format!(
                "4-octet AS capability length {} is not 4",
                data.len()
            ))
        })?;

        Ok(FourOctetAsCapability::new(raw.asn.get()))
    }

    /// Encode 4-octet AS capability to raw bytes - RFC 6793
    #[cfg(feature = "parser")]
    pub fn encode(&self) -> Bytes {
        let raw = RawFourOctetAs {
            asn: U32::new(self.asn),
        };
        Bytes::copy_from_slice(raw.as_bytes())
    }
}

/// BGPsec capability - RFC 8205 §2.1
///
/// Capability code 7, Capability Length 3. The value is:
///
/// ```text
///  0   1   2   3      4      5   6   7
/// +---------------------------------------+
/// | Version          | Dir |  Unassigned  |
/// +---------------------------------------+
/// |                AFI (2 octets)         |
/// +---------------------------------------+
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BgpsecCapability {
    /// BGPsec version, 4-bit field; RFC 8205 §2.1 defines version 0.
    pub version: u8,
    /// Direction bit: `true` to send BGPsec UPDATEs, `false` to receive them.
    pub send: bool,
    /// The three unassigned bits of the first octet, preserved for round-trip.
    pub unassigned: u8,
    /// Address Family Identifier.
    pub afi: Afi,
}

impl BgpsecCapability {
    /// Create a BGPsec capability with the unassigned bits set to zero.
    pub const fn new(version: u8, send: bool, afi: Afi) -> Self {
        Self {
            version,
            send,
            unassigned: 0,
            afi,
        }
    }

    /// Parse the BGPsec capability value from raw bytes - RFC 8205 §2.1.
    ///
    /// RFC 8205 §2.1: "The capability length for this capability MUST be set
    /// to 3." Any other length is rejected so the caller retains the bytes raw
    /// and reports the finding.
    #[cfg(feature = "parser")]
    pub fn parse(mut data: Bytes) -> Result<Self, ParserError> {
        if data.len() != 3 {
            return Err(ParserError::ParseError(format!(
                "BGPsec capability length {} is not 3",
                data.len()
            )));
        }

        let first = data.read_u8()?;
        let version = first >> 4;
        let send = (first & 0x08) != 0;
        let unassigned = first & 0x07;
        let afi = Afi::try_from(data.read_u16()?).map_err(|_| {
            ParserError::Unsupported("unsupported AFI in BGPsec capability".to_string())
        })?;

        Ok(Self {
            version,
            send,
            unassigned,
            afi,
        })
    }

    /// Encode the BGPsec capability to its 3-octet value - RFC 8205 §2.1.
    #[cfg(feature = "parser")]
    pub fn encode(&self) -> Bytes {
        let first =
            ((self.version & 0x0f) << 4) | (u8::from(self.send) << 3) | (self.unassigned & 0x07);
        let afi = u16::from(self.afi);
        Bytes::copy_from_slice(&[first, (afi >> 8) as u8, afi as u8])
    }
}

/// BGP Role capability - RFC 9234
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BgpRoleCapability {
    /// The BGP Role of this speaker
    pub role: BgpRole,
}

/// BGP Role values - RFC 9234, Section 4.1
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(u8)]
pub enum BgpRole {
    /// Provider (value 0)
    Provider = 0,
    /// Route Server (value 1)
    RouteServer = 1,
    /// Route Server Client (value 2)
    RouteServerClient = 2,
    /// Customer (value 3)
    Customer = 3,
    /// Peer (Lateral Peer) (value 4)
    Peer = 4,
}

impl From<BgpRole> for u8 {
    fn from(role: BgpRole) -> Self {
        role as u8
    }
}

impl TryFrom<u8> for BgpRole {
    type Error = ParserError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(BgpRole::Provider),
            1 => Ok(BgpRole::RouteServer),
            2 => Ok(BgpRole::RouteServerClient),
            3 => Ok(BgpRole::Customer),
            4 => Ok(BgpRole::Peer),
            _ => Err(ParserError::ParseError(format!(
                "Unknown BGP Role value: {}",
                value
            ))),
        }
    }
}

impl BgpRoleCapability {
    /// Create a new BGP Role capability
    pub fn new(role: BgpRole) -> Self {
        Self { role }
    }

    /// Parse BGP Role capability from raw bytes - RFC 9234
    /// Format: 1 byte containing the role value
    #[cfg(feature = "parser")]
    pub fn parse(mut data: Bytes) -> Result<Self, ParserError> {
        if data.len() != 1 {
            return Err(ParserError::ParseError(format!(
                "BGP Role capability length {} is not 1",
                data.len()
            )));
        }

        let role_u8 = data.read_u8()?;
        let role = BgpRole::try_from(role_u8)
            .map_err(|_| ParserError::Unsupported(format!("unsupported BGP Role {role_u8}")))?;
        Ok(BgpRoleCapability::new(role))
    }

    /// Encode BGP Role capability to raw bytes - RFC 9234
    #[cfg(feature = "parser")]
    pub fn encode(&self) -> Bytes {
        let mut bytes = BytesMut::with_capacity(1);
        bytes.put_u8(self.role as u8);
        bytes.freeze()
    }
}

#[cfg(all(test, feature = "parser"))]
mod tests {
    use super::*;

    #[test]
    fn test_parsing_capability() {
        // reserved
        assert!(BgpCapabilityType::from(0).is_reserved());
        assert!(BgpCapabilityType::from(255).is_reserved());

        // deprecated
        for code in [4, 66, 128, 129, 130, 131, 184, 185] {
            assert!(BgpCapabilityType::from(code).is_deprecated());
        }

        // unassigned
        let unassigned_ranges = [10..=63, 74..=127, 132..=183, 186..=238];
        for code in <[_; 4]>::into_iter(unassigned_ranges).flatten() {
            let ty = BgpCapabilityType::from(code);
            assert_eq!(ty, BgpCapabilityType::Unknown(code));
            assert!(!ty.is_deprecated() && !ty.is_reserved());
        }

        // valid capabilities
        assert_eq!(
            BgpCapabilityType::from(1),
            BgpCapabilityType::MULTIPROTOCOL_EXTENSIONS_FOR_BGP_4
        );
        assert_eq!(
            BgpCapabilityType::from(2),
            BgpCapabilityType::ROUTE_REFRESH_CAPABILITY_FOR_BGP_4
        );
        assert_eq!(
            BgpCapabilityType::from(3),
            BgpCapabilityType::OUTBOUND_ROUTE_FILTERING_CAPABILITY
        );
        assert_eq!(
            BgpCapabilityType::from(5),
            BgpCapabilityType::EXTENDED_NEXT_HOP_ENCODING
        );
        assert_eq!(
            BgpCapabilityType::from(6),
            BgpCapabilityType::BGP_EXTENDED_MESSAGE
        );
        assert_eq!(
            BgpCapabilityType::from(7),
            BgpCapabilityType::BGPSEC_CAPABILITY
        );
        assert_eq!(
            BgpCapabilityType::from(8),
            BgpCapabilityType::MULTIPLE_LABELS_CAPABILITY
        );
        assert_eq!(BgpCapabilityType::from(9), BgpCapabilityType::BGP_ROLE);

        assert_eq!(
            BgpCapabilityType::from(64),
            BgpCapabilityType::GRACEFUL_RESTART_CAPABILITY
        );
        assert_eq!(
            BgpCapabilityType::from(65),
            BgpCapabilityType::SUPPORT_FOR_4_OCTET_AS_NUMBER_CAPABILITY
        );
        assert_eq!(
            BgpCapabilityType::from(67),
            BgpCapabilityType::SUPPORT_FOR_DYNAMIC_CAPABILITY
        );
        assert_eq!(
            BgpCapabilityType::from(68),
            BgpCapabilityType::MULTISESSION_BGP_CAPABILITY
        );
        assert_eq!(
            BgpCapabilityType::from(69),
            BgpCapabilityType::ADD_PATH_CAPABILITY
        );
        assert_eq!(
            BgpCapabilityType::from(70),
            BgpCapabilityType::ENHANCED_ROUTE_REFRESH_CAPABILITY
        );
        assert_eq!(
            BgpCapabilityType::from(71),
            BgpCapabilityType::LONG_LIVED_GRACEFUL_RESTART_CAPABILITY
        );
        assert_eq!(
            BgpCapabilityType::from(72),
            BgpCapabilityType::ROUTING_POLICY_DISTRIBUTION
        );
        assert_eq!(
            BgpCapabilityType::from(73),
            BgpCapabilityType::FQDN_CAPABILITY
        );
    }

    #[test]
    fn test_reserved_for_experimental() {
        let experimental_range = 239..=254;
        for code in experimental_range {
            let ty = BgpCapabilityType::from(code);
            assert_eq!(ty, BgpCapabilityType::Unknown(code));
            assert!(ty.is_reserved_for_experimental_use());
        }
    }

    #[test]
    #[cfg(feature = "serde")]
    fn test_serde() {
        let ty = BgpCapabilityType::MULTIPROTOCOL_EXTENSIONS_FOR_BGP_4;
        let serialized = serde_json::to_string(&ty).unwrap();
        let deserialized: BgpCapabilityType = serde_json::from_str(&serialized).unwrap();
        assert_eq!(ty, deserialized);
    }

    #[test]
    fn test_extended_next_hop_capability() {
        use crate::models::network::{Afi, Safi};

        // Create capability with RFC 8950 standard combinations
        let entries = vec![
            ExtendedNextHopEntry {
                nlri_afi: Afi::Ipv4,
                nlri_safi: Safi::Unicast,
                nexthop_afi: Afi::Ipv6,
            },
            ExtendedNextHopEntry {
                nlri_afi: Afi::Ipv4,
                nlri_safi: Safi::MplsVpn,
                nexthop_afi: Afi::Ipv6,
            },
        ];

        let capability = ExtendedNextHopCapability::new(entries);

        // Test supports() method
        assert!(capability.supports(Afi::Ipv4, Safi::Unicast, Afi::Ipv6));
        assert!(capability.supports(Afi::Ipv4, Safi::MplsVpn, Afi::Ipv6));
        assert!(!capability.supports(Afi::Ipv4, Safi::Multicast, Afi::Ipv6));
        assert!(!capability.supports(Afi::Ipv6, Safi::Unicast, Afi::Ipv6));

        // Test supported_nlri_for_nexthop() method
        let supported = capability.supported_nlri_for_nexthop(Afi::Ipv6);
        assert_eq!(supported.len(), 2);
        assert!(supported.contains(&(Afi::Ipv4, Safi::Unicast)));
        assert!(supported.contains(&(Afi::Ipv4, Safi::MplsVpn)));

        let no_support = capability.supported_nlri_for_nexthop(Afi::Ipv4);
        assert!(no_support.is_empty());
    }

    #[test]
    fn test_extended_next_hop_capability_parsing() {
        use crate::models::network::{Afi, Safi};

        // Test parsing valid capability data
        // Entry 1: IPv4 Unicast (AFI=1, SAFI=1) with IPv6 NextHop (AFI=2)
        // Entry 2: IPv4 MPLS VPN (AFI=1, SAFI=128) with IPv6 NextHop (AFI=2)
        let capability_bytes = Bytes::from(vec![
            0x00, 0x01, // NLRI AFI = 1 (IPv4)
            0x00, 0x01, // NLRI SAFI = 1 (Unicast)
            0x00, 0x02, // NextHop AFI = 2 (IPv6)
            0x00, 0x01, // NLRI AFI = 1 (IPv4)
            0x00, 0x80, // NLRI SAFI = 128 (MPLS VPN)
            0x00, 0x02, // NextHop AFI = 2 (IPv6)
        ]);

        let parsed = ExtendedNextHopCapability::parse(capability_bytes).unwrap();

        assert_eq!(parsed.entries.len(), 2);

        // Check first entry
        assert_eq!(parsed.entries[0].nlri_afi, Afi::Ipv4);
        assert_eq!(parsed.entries[0].nlri_safi, Safi::Unicast);
        assert_eq!(parsed.entries[0].nexthop_afi, Afi::Ipv6);

        // Check second entry
        assert_eq!(parsed.entries[1].nlri_afi, Afi::Ipv4);
        assert_eq!(parsed.entries[1].nlri_safi, Safi::MplsVpn);
        assert_eq!(parsed.entries[1].nexthop_afi, Afi::Ipv6);

        // Test functionality
        assert!(parsed.supports(Afi::Ipv4, Safi::Unicast, Afi::Ipv6));
        assert!(parsed.supports(Afi::Ipv4, Safi::MplsVpn, Afi::Ipv6));
        assert!(!parsed.supports(Afi::Ipv4, Safi::Multicast, Afi::Ipv6));
    }

    #[test]
    fn test_extended_next_hop_capability_encoding() {
        use crate::models::network::{Afi, Safi};

        let entries = vec![
            ExtendedNextHopEntry {
                nlri_afi: Afi::Ipv4,
                nlri_safi: Safi::Unicast,
                nexthop_afi: Afi::Ipv6,
            },
            ExtendedNextHopEntry {
                nlri_afi: Afi::Ipv4,
                nlri_safi: Safi::MplsVpn,
                nexthop_afi: Afi::Ipv6,
            },
        ];

        let capability = ExtendedNextHopCapability::new(entries);
        let encoded = capability.encode();

        let expected = vec![
            0x00, 0x01, // NLRI AFI = 1 (IPv4)
            0x00, 0x01, // NLRI SAFI = 1 (Unicast)
            0x00, 0x02, // NextHop AFI = 2 (IPv6)
            0x00, 0x01, // NLRI AFI = 1 (IPv4)
            0x00, 0x80, // NLRI SAFI = 128 (MPLS VPN)
            0x00, 0x02, // NextHop AFI = 2 (IPv6)
        ];

        assert_eq!(encoded.to_vec(), expected);
    }

    #[test]
    fn test_extended_next_hop_capability_round_trip() {
        use crate::models::network::{Afi, Safi};

        let original_entries = vec![
            ExtendedNextHopEntry {
                nlri_afi: Afi::Ipv4,
                nlri_safi: Safi::Unicast,
                nexthop_afi: Afi::Ipv6,
            },
            ExtendedNextHopEntry {
                nlri_afi: Afi::Ipv4,
                nlri_safi: Safi::MulticastVpn,
                nexthop_afi: Afi::Ipv6,
            },
        ];

        let original = ExtendedNextHopCapability::new(original_entries);
        let encoded = original.encode();
        let parsed = ExtendedNextHopCapability::parse(encoded).unwrap();

        assert_eq!(original, parsed);
    }

    #[test]
    fn test_extended_next_hop_capability_invalid_length() {
        // Test with invalid length (not divisible by 6)
        let invalid_bytes = Bytes::from(vec![0x00, 0x01, 0x00, 0x01, 0x00]); // 5 bytes
        let result = ExtendedNextHopCapability::parse(invalid_bytes);
        assert!(result.is_err());

        if let Err(ParserError::ParseError(msg)) = result {
            assert!(msg.contains("not divisible by 6"));
        } else {
            panic!("Expected ParseError with divisibility message");
        }
    }

    #[test]
    fn test_extended_next_hop_capability_empty() {
        // Test with empty capability (valid - no entries)
        let empty_bytes = Bytes::from(vec![]);
        let parsed = ExtendedNextHopCapability::parse(empty_bytes).unwrap();
        assert_eq!(parsed.entries.len(), 0);

        // Test encoding empty capability
        let empty_capability = ExtendedNextHopCapability::new(vec![]);
        let encoded = empty_capability.encode();
        assert_eq!(encoded.len(), 0);
    }

    #[test]
    fn test_multiprotocol_extensions_capability() {
        use crate::models::network::{Afi, Safi};

        // Test IPv4 Unicast capability
        let capability = MultiprotocolExtensionsCapability::new(Afi::Ipv4, Safi::Unicast);

        // Test encoding
        let encoded = capability.encode();
        assert_eq!(encoded.len(), 4);
        assert_eq!(encoded[0], 0x00); // AFI high byte
        assert_eq!(encoded[1], 0x01); // AFI low byte (IPv4)
        assert_eq!(encoded[2], 0x00); // Reserved
        assert_eq!(encoded[3], 0x01); // SAFI (Unicast)

        // Test parsing
        let parsed = MultiprotocolExtensionsCapability::parse(encoded).unwrap();
        assert_eq!(parsed.afi, Afi::Ipv4);
        assert_eq!(parsed.safi, Safi::Unicast);
        assert_eq!(parsed, capability);
    }

    #[test]
    fn test_multiprotocol_extensions_capability_ipv6() {
        use crate::models::network::{Afi, Safi};

        // Test IPv6 Multicast capability
        let capability = MultiprotocolExtensionsCapability::new(Afi::Ipv6, Safi::Multicast);

        let encoded = capability.encode();
        let parsed = MultiprotocolExtensionsCapability::parse(encoded).unwrap();
        assert_eq!(parsed.afi, Afi::Ipv6);
        assert_eq!(parsed.safi, Safi::Multicast);
    }

    #[test]
    fn test_multiprotocol_extensions_capability_invalid_length() {
        // Test with invalid length
        let invalid_bytes = Bytes::from(vec![0x00, 0x01, 0x00]); // 3 bytes instead of 4
        let result = MultiprotocolExtensionsCapability::parse(invalid_bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_graceful_restart_capability() {
        use crate::models::network::{Afi, Safi};

        // Create capability with restart state and multiple address families
        let address_families = vec![
            GracefulRestartAddressFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                forwarding_state: true,
            },
            GracefulRestartAddressFamily {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                forwarding_state: false,
            },
        ];

        let capability = GracefulRestartCapability::new(true, 180, address_families);

        // Test encoding
        let encoded = capability.encode();
        assert_eq!(encoded.len(), 2 + 2 * 4); // 2 header bytes + 2 AF entries * 4 bytes each

        // Test parsing
        let parsed = GracefulRestartCapability::parse(encoded).unwrap();
        assert!(parsed.restart_state);
        assert_eq!(parsed.restart_time, 180);
        assert_eq!(parsed.address_families.len(), 2);

        // Check first AF
        assert_eq!(parsed.address_families[0].afi, Afi::Ipv4);
        assert_eq!(parsed.address_families[0].safi, Safi::Unicast);
        assert!(parsed.address_families[0].forwarding_state);

        // Check second AF
        assert_eq!(parsed.address_families[1].afi, Afi::Ipv6);
        assert_eq!(parsed.address_families[1].safi, Safi::Unicast);
        assert!(!parsed.address_families[1].forwarding_state);
    }

    #[test]
    fn test_graceful_restart_capability_no_restart_state() {
        // Test without restart state flag
        let capability = GracefulRestartCapability::new(false, 300, vec![]);

        let encoded = capability.encode();
        let parsed = GracefulRestartCapability::parse(encoded).unwrap();
        assert!(!parsed.restart_state);
        assert_eq!(parsed.restart_time, 300);
        assert_eq!(parsed.address_families.len(), 0);
    }

    #[test]
    fn test_graceful_restart_capability_invalid_length() {
        // Test with length that's not divisible by 4 after header
        let invalid_bytes = Bytes::from(vec![0x80, 0xB4, 0x00, 0x01, 0x01]); // 5 bytes total, 3 after header
        let result = GracefulRestartCapability::parse(invalid_bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_add_path_capability() {
        use crate::models::network::{Afi, Safi};

        // Create capability with multiple address families
        let address_families = vec![
            AddPathAddressFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                send_receive: AddPathSendReceive::SendReceive,
            },
            AddPathAddressFamily {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                send_receive: AddPathSendReceive::Receive,
            },
        ];

        let capability = AddPathCapability::new(address_families);

        // Test encoding
        let encoded = capability.encode();
        assert_eq!(encoded.len(), 2 * 4); // 2 AF entries * 4 bytes each

        // Test parsing
        let parsed = AddPathCapability::parse(encoded).unwrap();
        assert_eq!(parsed.address_families.len(), 2);

        // Check first AF
        assert_eq!(parsed.address_families[0].afi, Afi::Ipv4);
        assert_eq!(parsed.address_families[0].safi, Safi::Unicast);
        assert_eq!(
            parsed.address_families[0].send_receive,
            AddPathSendReceive::SendReceive
        );

        // Check second AF
        assert_eq!(parsed.address_families[1].afi, Afi::Ipv6);
        assert_eq!(parsed.address_families[1].safi, Safi::Unicast);
        assert_eq!(
            parsed.address_families[1].send_receive,
            AddPathSendReceive::Receive
        );
    }

    #[test]
    fn test_add_path_send_receive_values() {
        use AddPathSendReceive::*;

        assert_eq!(Receive as u8, 1);
        assert_eq!(Send as u8, 2);
        assert_eq!(SendReceive as u8, 3);

        assert_eq!(AddPathSendReceive::try_from(1).unwrap(), Receive);
        assert_eq!(AddPathSendReceive::try_from(2).unwrap(), Send);
        assert_eq!(AddPathSendReceive::try_from(3).unwrap(), SendReceive);

        // Invalid value
        assert!(AddPathSendReceive::try_from(4).is_err());
    }

    #[test]
    fn test_add_path_capability_invalid_length() {
        // Test with length that's not divisible by 4
        let invalid_bytes = Bytes::from(vec![0x00, 0x01, 0x01]); // 3 bytes
        let result = AddPathCapability::parse(invalid_bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_add_path_capability_empty() {
        // Test with empty capability (valid - no entries)
        let empty_bytes = Bytes::from(vec![]);
        let parsed = AddPathCapability::parse(empty_bytes).unwrap();
        assert_eq!(parsed.address_families.len(), 0);

        // Test encoding empty capability
        let empty_capability = AddPathCapability::new(vec![]);
        let encoded = empty_capability.encode();
        assert_eq!(encoded.len(), 0);
    }

    #[test]
    fn test_route_refresh_capability() {
        // Test creation
        let capability = RouteRefreshCapability::new();

        // Test encoding (should be empty)
        let encoded = capability.encode();
        assert_eq!(encoded.len(), 0);

        // Test parsing (should accept empty data)
        let parsed = RouteRefreshCapability::parse(encoded).unwrap();
        assert_eq!(parsed, capability);
    }

    #[test]
    fn test_route_refresh_capability_invalid_length() {
        // Test with non-empty data (should fail)
        let invalid_bytes = Bytes::from(vec![0x01]);
        let result = RouteRefreshCapability::parse(invalid_bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_four_octet_as_capability() {
        // Test various AS numbers
        let test_cases = [0, 65535, 65536, 4294967295];

        for asn in test_cases {
            let capability = FourOctetAsCapability::new(asn);

            // Test encoding
            let encoded = capability.encode();
            assert_eq!(encoded.len(), 4);

            // Test parsing
            let parsed = FourOctetAsCapability::parse(encoded).unwrap();
            assert_eq!(parsed.asn, asn);
            assert_eq!(parsed, capability);
        }
    }

    #[test]
    fn test_four_octet_as_capability_invalid_length() {
        // Test with wrong length
        let invalid_bytes = Bytes::from(vec![0x00, 0x01, 0x00]); // 3 bytes instead of 4
        let result = FourOctetAsCapability::parse(invalid_bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_bgp_role_capability() {
        use BgpRole::*;

        // Test all valid role values
        let test_cases = [
            (Provider, 0),
            (RouteServer, 1),
            (RouteServerClient, 2),
            (Customer, 3),
            (Peer, 4),
        ];

        for (role, expected_value) in test_cases {
            let capability = BgpRoleCapability::new(role);

            // Test encoding
            let encoded = capability.encode();
            assert_eq!(encoded.len(), 1);
            assert_eq!(encoded[0], expected_value);

            // Test parsing
            let parsed = BgpRoleCapability::parse(encoded).unwrap();
            assert_eq!(parsed.role, role);
            assert_eq!(parsed, capability);
        }
    }

    #[test]
    fn test_bgp_role_values() {
        use BgpRole::*;

        // Test enum values
        assert_eq!(Provider as u8, 0);
        assert_eq!(RouteServer as u8, 1);
        assert_eq!(RouteServerClient as u8, 2);
        assert_eq!(Customer as u8, 3);
        assert_eq!(Peer as u8, 4);

        // Test TryFrom conversion
        assert_eq!(BgpRole::try_from(0).unwrap(), Provider);
        assert_eq!(BgpRole::try_from(1).unwrap(), RouteServer);
        assert_eq!(BgpRole::try_from(2).unwrap(), RouteServerClient);
        assert_eq!(BgpRole::try_from(3).unwrap(), Customer);
        assert_eq!(BgpRole::try_from(4).unwrap(), Peer);

        // Test invalid value
        assert!(BgpRole::try_from(5).is_err());
        assert!(BgpRole::try_from(255).is_err());
    }

    #[test]
    fn test_bgp_role_capability_invalid_length() {
        // Test with wrong length
        let invalid_bytes = Bytes::from(vec![0x00, 0x01]); // 2 bytes instead of 1
        let result = BgpRoleCapability::parse(invalid_bytes);
        assert!(result.is_err());

        // Test with empty data
        let empty_bytes = Bytes::from(vec![]);
        let result = BgpRoleCapability::parse(empty_bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_bgp_role_capability_invalid_value() {
        // Test with invalid role value
        let invalid_bytes = Bytes::from(vec![5]); // 5 is not a valid role
        let result = BgpRoleCapability::parse(invalid_bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_bgp_extended_message_capability() {
        // Test creation
        let capability = BgpExtendedMessageCapability::new();

        // Test encoding (should be empty)
        let encoded = capability.encode();
        assert_eq!(encoded.len(), 0);

        // Test parsing (should accept empty data)
        let parsed = BgpExtendedMessageCapability::parse(encoded).unwrap();
        assert_eq!(parsed, capability);
    }

    #[test]
    fn test_bgp_extended_message_capability_invalid_length() {
        // Test with non-empty data (should fail)
        let invalid_bytes = Bytes::from(vec![0x01]);
        let result = BgpExtendedMessageCapability::parse(invalid_bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_bgpsec_capability() {
        use crate::models::network::Afi;

        // Version 0, receive (Dir=0), AFI 1 (IPv4): 00 00 01.
        let capability = BgpsecCapability::new(0, false, Afi::Ipv4);
        assert_eq!(capability.encode().as_ref(), &[0x00, 0x00, 0x01]);
        assert_eq!(
            BgpsecCapability::parse(capability.encode()).unwrap(),
            capability
        );

        // Version 1, send (Dir=1), unassigned bits 0b010, AFI 2 (IPv6).
        let capability = BgpsecCapability {
            version: 1,
            send: true,
            unassigned: 0x02,
            afi: Afi::Ipv6,
        };
        let encoded = capability.encode();
        assert_eq!(encoded.as_ref(), &[0x1a, 0x00, 0x02]);
        assert_eq!(BgpsecCapability::parse(encoded).unwrap(), capability);
    }

    #[test]
    fn test_bgpsec_capability_invalid_length() {
        for len in [0usize, 1, 2, 4] {
            let data = Bytes::from(vec![0u8; len]);
            assert!(
                BgpsecCapability::parse(data).is_err(),
                "length {len} must be rejected"
            );
        }
    }
}
