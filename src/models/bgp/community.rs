use crate::models::Asn;
use num_enum::{FromPrimitive, IntoPrimitive};
use std::fmt::{Display, Formatter};
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, PartialEq, Copy, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(untagged))]
pub enum MetaCommunity {
    Plain(Community),
    Extended(ExtendedCommunity),
    Ipv6Extended(Ipv6AddrExtCommunity),
    Large(LargeCommunity),
}

#[derive(Debug, PartialEq, Copy, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
pub enum Community {
    NoExport,
    NoAdvertise,
    NoExportSubConfed,
    Custom(Asn, u16),
}

/// Large community structure as defined in [RFC8092](https://datatracker.ietf.org/doc/html/rfc8092)
///
/// ## Display
///
/// Large community is displayed as `GLOBAL_ADMINISTRATOR:LOCAL_DATA_1:LOCAL_DATA_2`
#[derive(Debug, PartialEq, Clone, Copy, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
pub struct LargeCommunity {
    pub global_admin: u32,
    pub local_data: [u32; 2],
}

impl LargeCommunity {
    pub fn new(global_admin: u32, local_data: [u32; 2]) -> LargeCommunity {
        LargeCommunity {
            global_admin,
            local_data,
        }
    }
}

/// Type definitions of extended communities
#[derive(Debug, FromPrimitive, IntoPrimitive, PartialEq, Eq, Hash, Copy, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
#[repr(u8)]
pub enum ExtendedCommunityType {
    // transitive types
    TransitiveTwoOctetAs = 0x00,
    TransitiveIpv4Addr = 0x01,
    TransitiveFourOctetAs = 0x02,
    TransitiveOpaque = 0x03,
    /// Transport Class extended community type - RFC 9832 §13.2
    TransportClass = 0x0a,
    /// EVPN extended community - RFC 7432 §7
    Evpn = 0x06,

    // non-transitive types
    NonTransitiveTwoOctetAs = 0x40,
    NonTransitiveIpv4Addr = 0x41,
    NonTransitiveFourOctetAs = 0x42,
    NonTransitiveOpaque = 0x43,
    /// Non-Transitive Transport Class extended community type - RFC 9832 §13.2
    NonTransitiveTransportClass = 0x4a,
    // the rest are either draft or experimental
    #[num_enum(catch_all)]
    Unknown(u8),
}

impl ExtendedCommunityType {
    /// Map a wire type octet to a variant.
    ///
    /// [`From<u8>`] cannot be used in a constant context, and
    /// [`ExtendedCommunity::community_type`] is `const`, so the mapping is
    /// spelled out here. Keep it in step with the enum.
    pub const fn from_byte(byte: u8) -> Self {
        use ExtendedCommunityType::*;
        match byte {
            0x00 => TransitiveTwoOctetAs,
            0x01 => TransitiveIpv4Addr,
            0x02 => TransitiveFourOctetAs,
            0x03 => TransitiveOpaque,
            0x0a => TransportClass,
            0x06 => Evpn,
            0x40 => NonTransitiveTwoOctetAs,
            0x41 => NonTransitiveIpv4Addr,
            0x42 => NonTransitiveFourOctetAs,
            0x43 => NonTransitiveOpaque,
            0x4a => NonTransitiveTransportClass,
            other => Unknown(other),
        }
    }
}

/// Extended Communities.
///
/// ## Overview  
///
/// It is a 8-octet data that has flexible definition based on the types:
/// <https://datatracker.ietf.org/doc/html/rfc4360>
///
/// For more up-to-date definitions, see [IANA' website](https://www.iana.org/assignments/bgp-extended-communities/bgp-extended-communities.xhtml).
///
/// ```text
///    Each Extended Community is encoded as an 8-octet quantity, as
///    follows:
///
///       - Type Field  : 1 or 2 octets
///       - Value Field : Remaining octets
///
///        0                   1                   2                   3
///        0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
///       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///       |  Type high    |  Type low(*)  |                               |
///       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+          Value                |
///       |                                                               |
///       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///
///       (*) Present for Extended types only, used for the Value field
///           otherwise.
/// ```
#[derive(Debug, PartialEq, Clone, Copy, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
pub enum ExtendedCommunity {
    TransitiveTwoOctetAs(TwoOctetAsExtCommunity),
    TransitiveIpv4Addr(Ipv4AddrExtCommunity),
    TransitiveFourOctetAs(FourOctetAsExtCommunity),
    TransitiveOpaque(OpaqueExtCommunity),
    NonTransitiveTwoOctetAs(TwoOctetAsExtCommunity),
    NonTransitiveIpv4Addr(Ipv4AddrExtCommunity),
    NonTransitiveFourOctetAs(FourOctetAsExtCommunity),
    NonTransitiveOpaque(OpaqueExtCommunity),
    /// Flow-Spec Traffic Rate - RFC 8955 §7.1
    FlowSpecTrafficRate(FlowSpecTrafficRate),
    /// Flow-Spec Traffic Rate in Packets - RFC 8955 §7.2
    FlowSpecTrafficRatePackets(FlowSpecTrafficRatePackets),
    /// Flow-Spec Traffic Action - RFC 8955 §7.3
    FlowSpecTrafficAction(FlowSpecTrafficAction),
    /// Flow-Spec Redirect (2-octet AS, 0x8008) - RFC 8955 §7.4
    FlowSpecRedirect(TwoOctetAsExtCommunity),
    /// Flow-Spec Redirect (IPv4, 0x8108) - RFC 8955 §7.4
    FlowSpecRedirectIpv4(Ipv4AddrExtCommunity),
    /// Flow-Spec Redirect (4-octet AS, 0x8208) - RFC 8955 §7.4
    FlowSpecRedirectFourOctetAs(FourOctetAsExtCommunity),
    /// Flow-Spec Traffic Marking - RFC 8955 §7.5
    FlowSpecTrafficMarking(FlowSpecTrafficMarking),
    /// Flow-Spec Redirect-to-IPv4 - RFC 10085
    FlowSpecRedirectToIpv4(FlowSpecRedirectToIpv4),
    /// BGP Link Bandwidth - RFC 10005
    LinkBandwidth(LinkBandwidth),
    /// MAC Mobility - RFC 7432 §7.7
    MacMobility(MacMobility),
    /// Transport Class Route Target - RFC 9832 §4.3
    TransportClassRouteTarget(TransportClassRouteTarget),
    /// Color extended community - RFC 9012 §4.5
    Color(ColorExtCommunity),
    Raw([u8; 8]),
}

impl ExtendedCommunity {
    pub const fn community_type(&self) -> ExtendedCommunityType {
        use ExtendedCommunityType::*;
        match self {
            ExtendedCommunity::TransitiveTwoOctetAs(_) => TransitiveTwoOctetAs,
            ExtendedCommunity::TransitiveIpv4Addr(_) => TransitiveIpv4Addr,
            ExtendedCommunity::TransitiveFourOctetAs(_) => TransitiveFourOctetAs,
            ExtendedCommunity::TransitiveOpaque(_) => TransitiveOpaque,
            ExtendedCommunity::NonTransitiveTwoOctetAs(_) => NonTransitiveTwoOctetAs,
            ExtendedCommunity::NonTransitiveIpv4Addr(_) => NonTransitiveIpv4Addr,
            ExtendedCommunity::NonTransitiveFourOctetAs(_) => NonTransitiveFourOctetAs,
            ExtendedCommunity::NonTransitiveOpaque(_) => NonTransitiveOpaque,
            ExtendedCommunity::FlowSpecTrafficRate(_) => Unknown(0x80),
            ExtendedCommunity::FlowSpecTrafficRatePackets(_) => Unknown(0x80),
            ExtendedCommunity::FlowSpecTrafficAction(_) => Unknown(0x80),
            ExtendedCommunity::FlowSpecRedirect(_) => Unknown(0x80),
            ExtendedCommunity::FlowSpecRedirectIpv4(_) => Unknown(0x81),
            ExtendedCommunity::FlowSpecRedirectFourOctetAs(_) => Unknown(0x82),
            ExtendedCommunity::FlowSpecTrafficMarking(_) => Unknown(0x80),
            ExtendedCommunity::FlowSpecRedirectToIpv4(_) => TransitiveIpv4Addr,
            ExtendedCommunity::LinkBandwidth(link_bandwidth) => {
                if link_bandwidth.transitive {
                    TransitiveTwoOctetAs
                } else {
                    NonTransitiveTwoOctetAs
                }
            }
            ExtendedCommunity::MacMobility(_) => Evpn,
            ExtendedCommunity::TransportClassRouteTarget(tc) => {
                if tc.transitive {
                    TransportClass
                } else {
                    NonTransitiveTransportClass
                }
            }
            ExtendedCommunity::Color(_) => TransitiveOpaque,
            ExtendedCommunity::Raw(buffer) => ExtendedCommunityType::from_byte(buffer[0]),
        }
    }

    /// The MAC address carried by an EVPN Router's MAC Extended Community
    /// (type 0x06, subtype 0x03; RFC 9135 §8.1).
    ///
    /// The EVPN sub-types other than MAC Mobility are kept in the
    /// wire-preserving [`ExtendedCommunity::Raw`] form; this accessor decodes
    /// the Router's MAC from that form. RFC 9012 §4.2 requires this MAC to
    /// take precedence over the MAC carried in a VXLAN or NVGRE Encapsulation
    /// sub-TLV when both are present.
    pub fn router_mac(&self) -> Option<[u8; 6]> {
        match self {
            ExtendedCommunity::Raw(bytes) if bytes[0] == 0x06 && bytes[1] == 0x03 => {
                Some([bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]])
            }
            _ => None,
        }
    }

    /// The 24-bit ESI Label carried by an EVPN ESI Label Extended Community
    /// (type 0x06, subtype 0x01; RFC 7432 §7.5).
    ///
    /// RFC 9252 §4 and §6.1.1 allow this field to carry a transposed part of
    /// an SRv6 Service SID Argument. The EVPN sub-types other than MAC Mobility
    /// are kept in the wire-preserving [`ExtendedCommunity::Raw`] form; this
    /// accessor decodes the label from that form.
    pub fn evpn_esi_label(&self) -> Option<u32> {
        match self {
            ExtendedCommunity::Raw(bytes) if bytes[0] == 0x06 && bytes[1] == 0x01 => {
                Some(u32::from_be_bytes([0, bytes[5], bytes[6], bytes[7]]))
            }
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Clone, Copy, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
pub struct Ipv6AddrExtCommunity {
    pub community_type: ExtendedCommunityType,
    pub subtype: u8,
    // 16 octets
    pub global_admin: Ipv6Addr,
    // 2 octets
    pub local_admin: [u8; 2],
}

/// MAC Mobility Extended Community - RFC 7432 §7.7
///
/// Carried with a MAC/IP Advertisement (route type 2). The sequence number is
/// how a fabric orders competing advertisements for the same MAC: the highest
/// value wins, and a PE that sees a locally learned MAC it previously knew as
/// remote re-advertises it with the sequence number incremented.
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |  Type = 0x06  | Sub-Type = 0x00|     Flags   |   Reserved    |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                      Sequence Number                          |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
#[derive(Debug, PartialEq, Clone, Copy, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
pub struct MacMobility {
    /// Sticky/static flag (bit 0 of the flags octet): the MAC is considered
    /// immobile and does not take part in sequence-number comparison.
    pub sticky: bool,
    /// Sequence number, 32 bits big-endian.
    pub sequence: u32,
}

/// Two-Octet AS Specific Extended Community
///
/// <https://datatracker.ietf.org/doc/html/rfc4360#section-3.1>
#[derive(Debug, PartialEq, Clone, Copy, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
pub struct TwoOctetAsExtCommunity {
    pub subtype: u8,
    // 2 octet
    pub global_admin: Asn,
    // 4 octet
    pub local_admin: [u8; 4],
}

/// Four-Octet AS Specific Extended Community
///
/// <https://datatracker.ietf.org/doc/html/rfc5668#section-2>
#[derive(Debug, PartialEq, Clone, Copy, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
pub struct FourOctetAsExtCommunity {
    pub subtype: u8,
    // 4 octet
    pub global_admin: Asn,
    // 2 octet
    pub local_admin: [u8; 2],
}

/// IPv4 Address Specific Extended Community
///
/// <https://datatracker.ietf.org/doc/html/rfc4360#section-3.2>
#[derive(Debug, PartialEq, Clone, Copy, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
pub struct Ipv4AddrExtCommunity {
    pub subtype: u8,
    // 4 octet
    pub global_admin: Ipv4Addr,
    // 2 octet
    pub local_admin: [u8; 2],
}

/// Opaque Extended Community
///
/// <https://datatracker.ietf.org/doc/html/rfc4360#section-3.3>
#[derive(Debug, PartialEq, Clone, Copy, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
pub struct OpaqueExtCommunity {
    pub subtype: u8,
    // 6 octet
    pub value: [u8; 6],
}

/// BGP Link Bandwidth Extended Community
///
/// RFC 10005 - subtype 0x04
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
pub struct LinkBandwidth {
    /// Global Administrator value (2 octets)
    pub global_admin: u16,
    /// Bandwidth in bytes per second (IEEE 754 single-precision float)
    pub bandwidth: f32,
    /// Whether the community uses type 0x00 rather than non-transitive type 0x40
    pub transitive: bool,
}

impl PartialEq for LinkBandwidth {
    fn eq(&self, other: &Self) -> bool {
        self.global_admin == other.global_admin
            && self.bandwidth.to_bits() == other.bandwidth.to_bits()
            && self.transitive == other.transitive
    }
}

impl Eq for LinkBandwidth {}

/// Flow-Spec Traffic Rate Extended Community
///
/// RFC 8955 - subtype 0x06
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
pub struct FlowSpecTrafficRate {
    /// AS Number (2 octets)
    pub as_number: u16,
    /// Rate in bytes per second (IEEE 754 single precision float)
    pub rate_bytes_per_sec: f32,
}

impl PartialEq for FlowSpecTrafficRate {
    fn eq(&self, other: &Self) -> bool {
        self.as_number == other.as_number
            && self.rate_bytes_per_sec.to_bits() == other.rate_bytes_per_sec.to_bits()
    }
}

impl Eq for FlowSpecTrafficRate {}

/// Flow-Spec Traffic Rate in Packets Extended Community
///
/// RFC 8955 §7.2 - type 0x80, subtype 0x0c
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
pub struct FlowSpecTrafficRatePackets {
    /// 2-octet identifier (typically assigned from a 2-octet AS number)
    pub as_number: u16,
    /// Rate in packets per second (IEEE 754 single precision float)
    pub rate_packets_per_sec: f32,
}

impl PartialEq for FlowSpecTrafficRatePackets {
    fn eq(&self, other: &Self) -> bool {
        self.as_number == other.as_number
            && self.rate_packets_per_sec.to_bits() == other.rate_packets_per_sec.to_bits()
    }
}

impl Eq for FlowSpecTrafficRatePackets {}

/// Flow-Spec Traffic Action Extended Community
///
/// RFC 8955 §7.3 - subtype 0x07
#[derive(Debug, PartialEq, Clone, Copy, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
pub struct FlowSpecTrafficAction {
    /// Legacy 2-octet field retained for API compatibility.
    ///
    /// RFC 8955 §7.3 defines the leading octets of the 6-octet value field as
    /// reserved (ignored on decode, written as zero on encode), so decoded
    /// values always set this to `0` and encoding ignores it.
    pub as_number: u16,
    /// Terminal action - apply subsequent filtering rules when set
    pub terminal: bool,
    /// Sample action - enable traffic sampling
    pub sample: bool,
}

/// Flow-Spec Traffic Marking Extended Community
///
/// RFC 8955 §7.5 - subtype 0x09
#[derive(Debug, PartialEq, Clone, Copy, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
pub struct FlowSpecTrafficMarking {
    /// Legacy 2-octet field retained for API compatibility.
    ///
    /// RFC 8955 §7.5 defines the leading 42 bits of the 6-octet value field as
    /// reserved (ignored on decode, written as zero on encode), so decoded
    /// values always set this to `0` and encoding ignores it.
    pub as_number: u16,
    /// DSCP value (6 bits)
    pub dscp: u8,
}

/// Transport Class Route Target Extended Community - RFC 9832 §4.3
///
/// Type 0x0a (transitive) or 0x4a (non-transitive, reserved for future use),
/// subtype 0x02, followed by a 2-octet Reserved field and a 4-octet unsigned
/// Transport Class ID. The Reserved field is ignored on receipt and preserved
/// unaltered (RFC 9832 §4.3); [`TransportClassRouteTarget::new`] sets it to zero
/// for transmission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
pub struct TransportClassRouteTarget {
    /// Reserved field (2 octets); zero on transmission, preserved on receipt.
    pub reserved: u16,
    /// Transport Class ID (unsigned 32-bit integer)
    pub tc_id: u32,
    /// True for the transitive type 0x0a, false for the non-transitive type 0x4a
    pub transitive: bool,
}

impl TransportClassRouteTarget {
    /// Create a transitive Transport Class RT with the Reserved field zero.
    pub const fn new(tc_id: u32) -> Self {
        Self {
            reserved: 0,
            tc_id,
            transitive: true,
        }
    }

    /// Create a non-transitive Transport Class RT with the Reserved field zero.
    pub const fn new_non_transitive(tc_id: u32) -> Self {
        Self {
            reserved: 0,
            tc_id,
            transitive: false,
        }
    }
}

/// Color Extended Community - RFC 9012 §4.5
///
/// Transitive opaque extended community type 0x03, subtype 0x0b, carrying a
/// 2-octet Flags field and a 4-octet Color value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
pub struct ColorExtCommunity {
    /// Flags (2 octets), preserved on receipt
    pub flags: u16,
    /// Color value (unsigned 32-bit integer)
    pub color: u32,
}

impl ColorExtCommunity {
    /// Create a Color extended community with zero Flags.
    pub const fn new(color: u32) -> Self {
        Self { flags: 0, color }
    }
}

/// Flow-Spec Redirect-to-IPv4 Extended Community - RFC 10085
///
/// Transitive IPv4-address-specific extended community, subtype 0x0c. The
/// 4-octet Global Administrator sub-field is the redirection target IPv4
/// address and the least significant bit of the 2-octet Local Administrator
/// sub-field is the C (copy) bit. The reserved Local Administrator bits are
/// ignored on receipt and written as zero on encode.
#[derive(Debug, PartialEq, Clone, Copy, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
pub struct FlowSpecRedirectToIpv4 {
    /// IPv4 address that is the redirection target address.
    pub target: Ipv4Addr,
    /// C (copy) bit: redirect applies to copies of matching packets, not to the original stream.
    pub copy: bool,
}

impl Ipv6AddrExtCommunity {
    /// The Flow Specification redirect-to-IPv6 action, when this community is one.
    ///
    /// RFC 10085 registers the action as transitive IPv6-address-specific
    /// extended community type 0x000c, which is type octet 0x00 and subtype
    /// 0x0c. The Global Administrator sub-field is the redirection target
    /// address and the least significant bit of the Local Administrator
    /// sub-field is the C (copy) bit; returns that bit with the address.
    /// Reserved Local Administrator bits are ignored on receipt.
    pub fn flowspec_redirect_to_ipv6(&self) -> Option<(Ipv6Addr, bool)> {
        if u8::from(self.community_type) == 0x00 && self.subtype == 0x0c {
            Some((self.global_admin, self.local_admin[1] & 0x01 != 0))
        } else {
            None
        }
    }
}

impl FlowSpecTrafficRate {
    /// Create a new traffic rate community
    pub fn new(as_number: u16, rate_bytes_per_sec: f32) -> Self {
        Self {
            as_number,
            rate_bytes_per_sec,
        }
    }

    /// Create a "discard all traffic" rate (rate = 0.0)
    pub fn discard(as_number: u16) -> Self {
        Self {
            as_number,
            rate_bytes_per_sec: 0.0,
        }
    }
}

impl FlowSpecTrafficRatePackets {
    /// Create a new traffic-rate-packets community
    pub fn new(as_number: u16, rate_packets_per_sec: f32) -> Self {
        Self {
            as_number,
            rate_packets_per_sec,
        }
    }

    /// Create a "discard all traffic" rate (rate = 0.0)
    pub fn discard(as_number: u16) -> Self {
        Self {
            as_number,
            rate_packets_per_sec: 0.0,
        }
    }
}

impl FlowSpecTrafficAction {
    /// Create a new traffic action community
    pub fn new(as_number: u16, terminal: bool, sample: bool) -> Self {
        Self {
            as_number,
            terminal,
            sample,
        }
    }
}

impl FlowSpecTrafficMarking {
    /// Create a new traffic marking community
    pub fn new(as_number: u16, dscp: u8) -> Self {
        Self {
            as_number,
            dscp: dscp & 0x3F,
        } // Mask to 6 bits
    }
}

/////////////
// DISPLAY //
/////////////

struct ToHexString<'a>(&'a [u8]);

impl Display for ToHexString<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}

impl Display for Community {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Community::NoExport => write!(f, "no-export"),
            Community::NoAdvertise => write!(f, "no-advertise"),
            Community::NoExportSubConfed => write!(f, "no-export-sub-confed"),
            Community::Custom(asn, value) => write!(f, "{asn}:{value}"),
        }
    }
}

impl Display for LargeCommunity {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}:{}",
            self.global_admin, self.local_data[0], self.local_data[1]
        )
    }
}

impl Display for ExtendedCommunity {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let ec_type = u8::from(self.community_type());
        match self {
            ExtendedCommunity::TransitiveTwoOctetAs(ec)
            | ExtendedCommunity::NonTransitiveTwoOctetAs(ec) => {
                write!(
                    f,
                    "{}:{}:{}:{}",
                    ec_type,
                    ec.subtype,
                    ec.global_admin,
                    ToHexString(&ec.local_admin)
                )
            }
            ExtendedCommunity::TransitiveIpv4Addr(ec)
            | ExtendedCommunity::NonTransitiveIpv4Addr(ec) => {
                write!(
                    f,
                    "{}:{}:{}:{}",
                    ec_type,
                    ec.subtype,
                    ec.global_admin,
                    ToHexString(&ec.local_admin)
                )
            }
            ExtendedCommunity::TransitiveFourOctetAs(ec)
            | ExtendedCommunity::NonTransitiveFourOctetAs(ec) => {
                write!(
                    f,
                    "{}:{}:{}:{}",
                    ec_type,
                    ec.subtype,
                    ec.global_admin,
                    ToHexString(&ec.local_admin)
                )
            }
            ExtendedCommunity::TransitiveOpaque(ec)
            | ExtendedCommunity::NonTransitiveOpaque(ec) => {
                write!(f, "{}:{}:{}", ec_type, ec.subtype, ToHexString(&ec.value))
            }
            ExtendedCommunity::FlowSpecTrafficRate(rate) => {
                write!(
                    f,
                    "rate:{} bytes/sec (AS {})",
                    rate.rate_bytes_per_sec, rate.as_number
                )
            }
            ExtendedCommunity::FlowSpecTrafficRatePackets(rate) => {
                write!(
                    f,
                    "rate:{} packets/sec (AS {})",
                    rate.rate_packets_per_sec, rate.as_number
                )
            }
            ExtendedCommunity::FlowSpecTrafficAction(action) => {
                let mut flags = Vec::new();
                if action.terminal {
                    flags.push("terminal");
                }
                if action.sample {
                    flags.push("sample");
                }
                write!(f, "action:{} (AS {})", flags.join(","), action.as_number)
            }
            ExtendedCommunity::FlowSpecRedirect(redirect) => {
                write!(
                    f,
                    "redirect:AS{}:{}",
                    redirect.global_admin,
                    ToHexString(&redirect.local_admin)
                )
            }
            ExtendedCommunity::FlowSpecRedirectIpv4(redirect) => {
                write!(
                    f,
                    "redirect:{}:{}",
                    redirect.global_admin,
                    ToHexString(&redirect.local_admin)
                )
            }
            ExtendedCommunity::FlowSpecRedirectFourOctetAs(redirect) => {
                write!(
                    f,
                    "redirect:AS{}:{}",
                    redirect.global_admin,
                    ToHexString(&redirect.local_admin)
                )
            }
            ExtendedCommunity::FlowSpecTrafficMarking(marking) => {
                write!(f, "mark:DSCP{} (AS {})", marking.dscp, marking.as_number)
            }
            ExtendedCommunity::FlowSpecRedirectToIpv4(redirect) => {
                write!(f, "redirect-to-ip:{}", redirect.target)?;
                if redirect.copy {
                    write!(f, " (copy)")?;
                }
                Ok(())
            }
            ExtendedCommunity::LinkBandwidth(link_bandwidth) => {
                write!(
                    f,
                    "{}:{}:{}:{}",
                    ec_type, 0x04, link_bandwidth.global_admin, link_bandwidth.bandwidth
                )
            }
            ExtendedCommunity::MacMobility(mobility) => {
                write!(
                    f,
                    "{}:{}:{}:{}",
                    ec_type,
                    0x00,
                    u8::from(mobility.sticky),
                    mobility.sequence
                )
            }
            ExtendedCommunity::TransportClassRouteTarget(tc) => {
                let kind = if tc.transitive {
                    "transport-target"
                } else {
                    "non-transitive-transport-target"
                };
                write!(f, "{kind}:{}:{}", tc.reserved, tc.tc_id)
            }
            ExtendedCommunity::Color(color) => {
                write!(f, "color:{}:{}", color.flags, color.color)
            }
            ExtendedCommunity::Raw(ec) => {
                write!(f, "{}", ToHexString(ec))
            }
        }
    }
}

impl Display for Ipv6AddrExtCommunity {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}:{}:{}",
            u8::from(self.community_type),
            self.subtype,
            self.global_admin,
            ToHexString(&self.local_admin)
        )
    }
}

impl Display for MetaCommunity {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            MetaCommunity::Plain(c) => write!(f, "{c}"),
            MetaCommunity::Extended(c) => write!(f, "{c}"),
            MetaCommunity::Large(c) => write!(f, "{c}"),
            MetaCommunity::Ipv6Extended(c) => write!(f, "{c}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_large_community_new() {
        let global_admin = 56;
        let local_data = [3, 4];
        let large_comm = LargeCommunity::new(global_admin, local_data);
        assert_eq!(large_comm.global_admin, global_admin);
        assert_eq!(large_comm.local_data, local_data);
    }

    #[test]
    fn test_extended_community_community_type() {
        let two_octet_as_ext_comm = TwoOctetAsExtCommunity {
            subtype: 0,
            global_admin: Asn::new_32bit(0),
            local_admin: [0; 4],
        };
        let extended_community = ExtendedCommunity::TransitiveTwoOctetAs(two_octet_as_ext_comm);
        assert_eq!(
            extended_community.community_type(),
            ExtendedCommunityType::TransitiveTwoOctetAs
        );
    }

    #[test]
    fn test_display_community() {
        assert_eq!(format!("{}", Community::NoExport), "no-export");
        assert_eq!(format!("{}", Community::NoAdvertise), "no-advertise");
        assert_eq!(
            format!("{}", Community::NoExportSubConfed),
            "no-export-sub-confed"
        );
        assert_eq!(
            format!("{}", Community::Custom(Asn::new_32bit(64512), 100)),
            "64512:100"
        );
    }

    #[test]
    fn test_display_large_community() {
        let large_community = LargeCommunity::new(1, [2, 3]);
        assert_eq!(format!("{large_community}"), "1:2:3");
    }

    #[test]
    fn test_display_extended_community() {
        let two_octet_as_ext_comm = TwoOctetAsExtCommunity {
            subtype: 0,
            global_admin: Asn::new_32bit(0),
            local_admin: [0; 4],
        };
        let extended_community = ExtendedCommunity::TransitiveTwoOctetAs(two_octet_as_ext_comm);
        assert_eq!(format!("{extended_community}"), "0:0:0:00000000");

        let two_octet_as_ext_comm = TwoOctetAsExtCommunity {
            subtype: 0,
            global_admin: Asn::new_32bit(0),
            local_admin: [0; 4],
        };
        let extended_community = ExtendedCommunity::NonTransitiveTwoOctetAs(two_octet_as_ext_comm);
        assert_eq!(format!("{extended_community}"), "64:0:0:00000000");

        let ipv4_ext_comm = Ipv4AddrExtCommunity {
            subtype: 1,
            global_admin: "192.168.1.1".parse().unwrap(),
            local_admin: [5, 6],
        };
        let extended_community = ExtendedCommunity::TransitiveIpv4Addr(ipv4_ext_comm);
        assert_eq!(format!("{extended_community}"), "1:1:192.168.1.1:0506");

        let ipv4_ext_comm = Ipv4AddrExtCommunity {
            subtype: 1,
            global_admin: "192.168.1.1".parse().unwrap(),
            local_admin: [5, 6],
        };
        let extended_community = ExtendedCommunity::NonTransitiveIpv4Addr(ipv4_ext_comm);
        assert_eq!(format!("{extended_community}"), "65:1:192.168.1.1:0506");

        let four_octet_as_ext_comm = FourOctetAsExtCommunity {
            subtype: 2,
            global_admin: Asn::new_32bit(64512),
            local_admin: [7, 8],
        };
        let extended_community = ExtendedCommunity::TransitiveFourOctetAs(four_octet_as_ext_comm);
        assert_eq!(format!("{extended_community}"), "2:2:64512:0708");

        let four_octet_as_ext_comm = FourOctetAsExtCommunity {
            subtype: 2,
            global_admin: Asn::new_32bit(64512),
            local_admin: [7, 8],
        };
        let extended_community =
            ExtendedCommunity::NonTransitiveFourOctetAs(four_octet_as_ext_comm);
        assert_eq!(format!("{extended_community}"), "66:2:64512:0708");

        let opaque_ext_comm = OpaqueExtCommunity {
            subtype: 3,
            value: [9, 10, 11, 12, 13, 14],
        };
        let extended_community = ExtendedCommunity::TransitiveOpaque(opaque_ext_comm);
        assert_eq!(format!("{extended_community}"), "3:3:090A0B0C0D0E");

        let opaque_ext_comm = OpaqueExtCommunity {
            subtype: 3,
            value: [9, 10, 11, 12, 13, 14],
        };
        let extended_community = ExtendedCommunity::NonTransitiveOpaque(opaque_ext_comm);
        assert_eq!(format!("{extended_community}"), "67:3:090A0B0C0D0E");

        let link_bandwidth = ExtendedCommunity::LinkBandwidth(LinkBandwidth {
            global_admin: 1,
            bandwidth: 1000.0,
            transitive: true,
        });
        assert_eq!(format!("{link_bandwidth}"), "0:4:1:1000");

        let link_bandwidth = ExtendedCommunity::LinkBandwidth(LinkBandwidth {
            global_admin: 1,
            bandwidth: 1000.0,
            transitive: false,
        });
        assert_eq!(format!("{link_bandwidth}"), "64:4:1:1000");

        let raw_ext_comm = [0, 1, 2, 3, 4, 5, 6, 7];
        let extended_community = ExtendedCommunity::Raw(raw_ext_comm);
        assert_eq!(format!("{extended_community}"), "0001020304050607");
    }

    #[test]
    fn test_display_ipv6_addr_ext_community() {
        let ipv6_addr_ext_comm = Ipv6AddrExtCommunity {
            community_type: ExtendedCommunityType::TransitiveTwoOctetAs,
            subtype: 0,
            global_admin: "2001:db8::8a2e:370:7334".parse().unwrap(),
            local_admin: [0, 1],
        };
        assert_eq!(
            format!("{ipv6_addr_ext_comm}"),
            "0:0:2001:db8::8a2e:370:7334:0001"
        );
    }

    #[test]
    fn test_display_meta_community() {
        let large_community = LargeCommunity::new(1, [2, 3]);
        let meta_community = MetaCommunity::Large(large_community);
        assert_eq!(format!("{meta_community}"), "1:2:3");
    }

    #[test]
    fn test_to_hex_string() {
        // Test empty array
        assert_eq!(format!("{}", ToHexString(&[])), "");

        // Test single byte
        assert_eq!(format!("{}", ToHexString(&[0x0A])), "0A");

        // Test multiple bytes
        assert_eq!(format!("{}", ToHexString(&[0x0A, 0x0B, 0x0C])), "0A0B0C");

        // Test zero byte
        assert_eq!(format!("{}", ToHexString(&[0x00])), "00");

        // Test byte with value > 0x0F (needs two hex digits)
        assert_eq!(format!("{}", ToHexString(&[0x10])), "10");

        // Test mixed bytes
        assert_eq!(
            format!("{}", ToHexString(&[0x00, 0x0F, 0x10, 0xFF])),
            "000F10FF"
        );
    }

    #[test]
    #[cfg(feature = "serde")]
    fn test_serde() {
        let meta_community = MetaCommunity::Large(LargeCommunity::new(1, [2, 3]));
        let serialized = serde_json::to_string(&meta_community).unwrap();
        let deserialized: MetaCommunity = serde_json::from_str(&serialized).unwrap();
        assert_eq!(meta_community, deserialized);

        let meta_community = MetaCommunity::Extended(ExtendedCommunity::TransitiveTwoOctetAs(
            TwoOctetAsExtCommunity {
                subtype: 0,
                global_admin: Asn::new_32bit(0),
                local_admin: [0; 4],
            },
        ));
        let serialized = serde_json::to_string(&meta_community).unwrap();
        let deserialized: MetaCommunity = serde_json::from_str(&serialized).unwrap();
        assert_eq!(meta_community, deserialized);

        let meta_community = MetaCommunity::Plain(Community::NoExport);
        let serialized = serde_json::to_string(&meta_community).unwrap();
        let deserialized: MetaCommunity = serde_json::from_str(&serialized).unwrap();
        assert_eq!(meta_community, deserialized);

        let meta_community = MetaCommunity::Ipv6Extended(Ipv6AddrExtCommunity {
            community_type: ExtendedCommunityType::TransitiveTwoOctetAs,
            subtype: 0,
            global_admin: "2001:db8::8a2e:370:7334".parse().unwrap(),
            local_admin: [0, 1],
        });
        let serialized = serde_json::to_string(&meta_community).unwrap();
        let deserialized: MetaCommunity = serde_json::from_str(&serialized).unwrap();
        assert_eq!(meta_community, deserialized);
    }

    #[test]
    fn test_flowspec_traffic_rate() {
        let rate = FlowSpecTrafficRate::new(64512, 1000.0);
        assert_eq!(rate.as_number, 64512);
        assert_eq!(rate.rate_bytes_per_sec, 1000.0);

        let discard = FlowSpecTrafficRate::discard(64512);
        assert_eq!(discard.rate_bytes_per_sec, 0.0);

        let pkt_rate = FlowSpecTrafficRatePackets::new(64512, 500.0);
        assert_eq!(pkt_rate.as_number, 64512);
        assert_eq!(pkt_rate.rate_packets_per_sec, 500.0);

        let pkt_discard = FlowSpecTrafficRatePackets::discard(64512);
        assert_eq!(pkt_discard.rate_packets_per_sec, 0.0);
    }

    #[test]
    fn test_flowspec_traffic_action() {
        let action = FlowSpecTrafficAction::new(64512, true, false);
        assert_eq!(action.as_number, 64512);
        assert!(action.terminal);
        assert!(!action.sample);
    }

    #[test]
    fn test_flowspec_traffic_marking() {
        let marking = FlowSpecTrafficMarking::new(64512, 46); // EF DSCP
        assert_eq!(marking.as_number, 64512);
        assert_eq!(marking.dscp, 46);

        // Test DSCP masking
        let masked = FlowSpecTrafficMarking::new(64512, 255);
        assert_eq!(masked.dscp, 63); // Should be masked to 6 bits
    }

    #[test]
    fn test_flowspec_community_display() {
        let rate = ExtendedCommunity::FlowSpecTrafficRate(FlowSpecTrafficRate::new(64512, 1000.0));
        assert_eq!(format!("{}", rate), "rate:1000 bytes/sec (AS 64512)");

        let pkt_rate = ExtendedCommunity::FlowSpecTrafficRatePackets(
            FlowSpecTrafficRatePackets::new(64512, 1000.0),
        );
        assert_eq!(format!("{}", pkt_rate), "rate:1000 packets/sec (AS 64512)");

        let action =
            ExtendedCommunity::FlowSpecTrafficAction(FlowSpecTrafficAction::new(64512, true, true));
        assert_eq!(format!("{}", action), "action:terminal,sample (AS 64512)");

        let redirect_as2 = ExtendedCommunity::FlowSpecRedirect(TwoOctetAsExtCommunity {
            subtype: 0x08,
            global_admin: Asn::new_16bit(64512),
            local_admin: [0x00, 0x00, 0x00, 0x64],
        });
        assert_eq!(format!("{}", redirect_as2), "redirect:AS64512:00000064");

        let redirect_ipv4 = ExtendedCommunity::FlowSpecRedirectIpv4(Ipv4AddrExtCommunity {
            subtype: 0x08,
            global_admin: Ipv4Addr::new(192, 0, 2, 1),
            local_admin: [0x00, 0x64],
        });
        assert_eq!(format!("{}", redirect_ipv4), "redirect:192.0.2.1:0064");

        let redirect_as4 =
            ExtendedCommunity::FlowSpecRedirectFourOctetAs(FourOctetAsExtCommunity {
                subtype: 0x08,
                global_admin: Asn::new_32bit(4_200_000_001),
                local_admin: [0x00, 0x64],
            });
        assert_eq!(format!("{}", redirect_as4), "redirect:AS4200000001:0064");

        let marking =
            ExtendedCommunity::FlowSpecTrafficMarking(FlowSpecTrafficMarking::new(64512, 46));
        assert_eq!(format!("{}", marking), "mark:DSCP46 (AS 64512)");
    }

    #[test]
    fn test_flowspec_redirect_to_ipv4_display() {
        let redirect = ExtendedCommunity::FlowSpecRedirectToIpv4(FlowSpecRedirectToIpv4 {
            target: Ipv4Addr::new(192, 0, 2, 1),
            copy: false,
        });
        assert_eq!(format!("{redirect}"), "redirect-to-ip:192.0.2.1");

        let copy = ExtendedCommunity::FlowSpecRedirectToIpv4(FlowSpecRedirectToIpv4 {
            target: Ipv4Addr::new(192, 0, 2, 1),
            copy: true,
        });
        assert_eq!(format!("{copy}"), "redirect-to-ip:192.0.2.1 (copy)");
    }
}
