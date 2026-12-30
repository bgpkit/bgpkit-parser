//! BGP Tunnel Encapsulation data structures based on RFC 9012

use crate::models::ExtendedCommunity;
use std::fmt::{Display, Formatter};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// BGP Tunnel Encapsulation Types as defined in RFC 9012 and IANA registry.
///
/// Tunnel type codes that the parser does not know are kept verbatim in
/// [`TunnelType::Unknown`] so that a parsed attribute re-encodes byte-for-byte
/// (RFC 9012 §13: an unrecognized TLV must remain in the attribute).
#[derive(Debug, PartialEq, Eq, Hash, Copy, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(u16)]
pub enum TunnelType {
    Reserved = 0,
    /// L2TPv3 over IP
    L2tpv3OverIp = 1,
    /// GRE
    Gre = 2,
    /// Transmit tunnel endpoint (DEPRECATED)
    TransmitTunnelEndpoint = 3,
    /// IPsec in Tunnel-mode (DEPRECATED)
    IpsecTunnelMode = 4,
    /// IP in IP tunnel with IPsec Transport Mode
    IpInIpWithIpsecTransport = 5,
    /// MPLS-in-IP tunnel with IPsec Transport Mode
    MplsInIpWithIpsecTransport = 6,
    /// IP in IP
    IpInIp = 7,
    /// VXLAN Encapsulation
    Vxlan = 8,
    /// NVGRE Encapsulation
    Nvgre = 9,
    /// MPLS Encapsulation
    Mpls = 10,
    /// MPLS in GRE Encapsulation
    MplsInGre = 11,
    /// VXLAN GPE Encapsulation
    VxlanGpe = 12,
    /// MPLS in UDP Encapsulation
    MplsInUdp = 13,
    /// IPv6 Tunnel
    Ipv6Tunnel = 14,
    /// SR Policy
    SrPolicy = 15,
    /// Bare
    Bare = 16,
    /// SR Tunnel (DEPRECATED)
    SrTunnel = 17,
    /// Cloud Security
    CloudSecurity = 18,
    /// Geneve Encapsulation
    Geneve = 19,
    /// Any Encapsulation
    AnyEncapsulation = 20,
    /// GTP Tunnel Type
    GtpTunnel = 21,
    /// Dynamic Path Selection (DPS) Tunnel Encapsulation
    DpsTunnel = 22,
    /// Tunnel type code not defined by RFC 9012; the raw code is preserved.
    Unknown(u16),
}

impl From<u16> for TunnelType {
    fn from(value: u16) -> Self {
        match value {
            0 => TunnelType::Reserved,
            1 => TunnelType::L2tpv3OverIp,
            2 => TunnelType::Gre,
            3 => TunnelType::TransmitTunnelEndpoint,
            4 => TunnelType::IpsecTunnelMode,
            5 => TunnelType::IpInIpWithIpsecTransport,
            6 => TunnelType::MplsInIpWithIpsecTransport,
            7 => TunnelType::IpInIp,
            8 => TunnelType::Vxlan,
            9 => TunnelType::Nvgre,
            10 => TunnelType::Mpls,
            11 => TunnelType::MplsInGre,
            12 => TunnelType::VxlanGpe,
            13 => TunnelType::MplsInUdp,
            14 => TunnelType::Ipv6Tunnel,
            15 => TunnelType::SrPolicy,
            16 => TunnelType::Bare,
            17 => TunnelType::SrTunnel,
            18 => TunnelType::CloudSecurity,
            19 => TunnelType::Geneve,
            20 => TunnelType::AnyEncapsulation,
            21 => TunnelType::GtpTunnel,
            22 => TunnelType::DpsTunnel,
            other => TunnelType::Unknown(other),
        }
    }
}

impl From<TunnelType> for u16 {
    fn from(value: TunnelType) -> Self {
        match value {
            TunnelType::Reserved => 0,
            TunnelType::L2tpv3OverIp => 1,
            TunnelType::Gre => 2,
            TunnelType::TransmitTunnelEndpoint => 3,
            TunnelType::IpsecTunnelMode => 4,
            TunnelType::IpInIpWithIpsecTransport => 5,
            TunnelType::MplsInIpWithIpsecTransport => 6,
            TunnelType::IpInIp => 7,
            TunnelType::Vxlan => 8,
            TunnelType::Nvgre => 9,
            TunnelType::Mpls => 10,
            TunnelType::MplsInGre => 11,
            TunnelType::VxlanGpe => 12,
            TunnelType::MplsInUdp => 13,
            TunnelType::Ipv6Tunnel => 14,
            TunnelType::SrPolicy => 15,
            TunnelType::Bare => 16,
            TunnelType::SrTunnel => 17,
            TunnelType::CloudSecurity => 18,
            TunnelType::Geneve => 19,
            TunnelType::AnyEncapsulation => 20,
            TunnelType::GtpTunnel => 21,
            TunnelType::DpsTunnel => 22,
            TunnelType::Unknown(code) => code,
        }
    }
}

impl TunnelType {
    /// Whether this tunnel type requires an outer UDP encapsulation
    /// (RFC 9012 §3.3). Other tunnel types treat a UDP Destination Port
    /// sub-TLV as unrecognized (§3.3).
    pub(crate) fn uses_outer_udp(self) -> bool {
        matches!(
            self,
            TunnelType::Vxlan
                | TunnelType::VxlanGpe
                | TunnelType::MplsInUdp
                | TunnelType::Geneve
                | TunnelType::GtpTunnel
        )
    }

    /// Whether the encapsulation header carries a virtual network identifier
    /// (RFC 9012 §3.5, §9).
    pub(crate) fn has_virtual_network_identifier(self) -> bool {
        matches!(
            self,
            TunnelType::Vxlan | TunnelType::Nvgre | TunnelType::VxlanGpe | TunnelType::Geneve
        )
    }

    /// For "X-in-Y" tunnel types, the payload protocol "X" as an Ethertype.
    ///
    /// RFC 9012 §3.4.1: a Protocol Type sub-TLV on an X-in-Y tunnel that names
    /// anything other than X is ignored.
    pub(crate) fn x_in_y_payload_ethertype(self) -> Option<u16> {
        match self {
            TunnelType::IpInIpWithIpsecTransport => Some(0x0800),
            TunnelType::MplsInIpWithIpsecTransport | TunnelType::MplsInGre => Some(0x8847),
            _ => None,
        }
    }
}

/// BGP Tunnel Encapsulation Sub-TLV Types.
///
/// Sub-TLV type codes the parser does not know are kept verbatim in
/// [`SubTlvType::Unknown`] so that they re-encode to the original type octet
/// and length form (RFC 9012 §13).
#[derive(Debug, PartialEq, Eq, Hash, Copy, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(u8)]
pub enum SubTlvType {
    Reserved = 0,
    /// Encapsulation Sub-TLV
    Encapsulation = 1,
    /// Protocol Type Sub-TLV
    ProtocolType = 2,
    /// IPsec Tunnel Authenticator Sub-TLV (DEPRECATED)
    IpsecTunnelAuthenticator = 3,
    /// Color Sub-TLV
    Color = 4,
    /// Load-Balancing Block Sub-TLV
    LoadBalancingBlock = 5,
    /// Tunnel Egress Endpoint Sub-TLV
    TunnelEgressEndpoint = 6,
    /// DS Field Sub-TLV
    DsField = 7,
    /// UDP Destination Port Sub-TLV
    UdpDestinationPort = 8,
    /// Embedded Label Handling Sub-TLV
    EmbeddedLabelHandling = 9,
    /// MPLS Label Stack Sub-TLV
    MplsLabelStack = 10,
    /// Prefix-SID Sub-TLV
    PrefixSid = 11,
    /// Preference Sub-TLV
    Preference = 12,
    /// Binding SID Sub-TLV
    BindingSid = 13,
    /// ENLP Sub-TLV
    Enlp = 14,
    /// Priority Sub-TLV
    Priority = 15,
    /// SPI/SI Representation Sub-TLV
    SpiSiRepresentation = 16,
    /// IPv6 SID Structure Sub-TLV
    Ipv6SidStructure = 17,
    /// IPv4 SID Sub-TLV
    Ipv4Sid = 18,
    /// IPv6 SID Sub-TLV
    Ipv6Sid = 19,
    /// SRv6 Binding SID Sub-TLV
    Srv6BindingSid = 20,
    /// Segment List Sub-TLV
    SegmentList = 128,
    /// Policy Candidate Path Name Sub-TLV
    PolicyCandidatePathName = 129,
    /// Sub-TLV type code not defined by RFC 9012; the raw code is preserved.
    Unknown(u8),
}

impl From<u8> for SubTlvType {
    fn from(value: u8) -> Self {
        match value {
            0 => SubTlvType::Reserved,
            1 => SubTlvType::Encapsulation,
            2 => SubTlvType::ProtocolType,
            3 => SubTlvType::IpsecTunnelAuthenticator,
            4 => SubTlvType::Color,
            5 => SubTlvType::LoadBalancingBlock,
            6 => SubTlvType::TunnelEgressEndpoint,
            7 => SubTlvType::DsField,
            8 => SubTlvType::UdpDestinationPort,
            9 => SubTlvType::EmbeddedLabelHandling,
            10 => SubTlvType::MplsLabelStack,
            11 => SubTlvType::PrefixSid,
            12 => SubTlvType::Preference,
            13 => SubTlvType::BindingSid,
            14 => SubTlvType::Enlp,
            15 => SubTlvType::Priority,
            16 => SubTlvType::SpiSiRepresentation,
            17 => SubTlvType::Ipv6SidStructure,
            18 => SubTlvType::Ipv4Sid,
            19 => SubTlvType::Ipv6Sid,
            20 => SubTlvType::Srv6BindingSid,
            128 => SubTlvType::SegmentList,
            129 => SubTlvType::PolicyCandidatePathName,
            other => SubTlvType::Unknown(other),
        }
    }
}

impl From<SubTlvType> for u8 {
    fn from(value: SubTlvType) -> Self {
        match value {
            SubTlvType::Reserved => 0,
            SubTlvType::Encapsulation => 1,
            SubTlvType::ProtocolType => 2,
            SubTlvType::IpsecTunnelAuthenticator => 3,
            SubTlvType::Color => 4,
            SubTlvType::LoadBalancingBlock => 5,
            SubTlvType::TunnelEgressEndpoint => 6,
            SubTlvType::DsField => 7,
            SubTlvType::UdpDestinationPort => 8,
            SubTlvType::EmbeddedLabelHandling => 9,
            SubTlvType::MplsLabelStack => 10,
            SubTlvType::PrefixSid => 11,
            SubTlvType::Preference => 12,
            SubTlvType::BindingSid => 13,
            SubTlvType::Enlp => 14,
            SubTlvType::Priority => 15,
            SubTlvType::SpiSiRepresentation => 16,
            SubTlvType::Ipv6SidStructure => 17,
            SubTlvType::Ipv4Sid => 18,
            SubTlvType::Ipv6Sid => 19,
            SubTlvType::Srv6BindingSid => 20,
            SubTlvType::SegmentList => 128,
            SubTlvType::PolicyCandidatePathName => 129,
            SubTlvType::Unknown(code) => code,
        }
    }
}

/// Sub-TLV structure for Tunnel Encapsulation
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SubTlv {
    pub sub_tlv_type: SubTlvType,
    pub value: Vec<u8>,
}

impl SubTlv {
    pub fn new(sub_tlv_type: SubTlvType, value: Vec<u8>) -> Self {
        Self {
            sub_tlv_type,
            value,
        }
    }
}

/// Decoded VXLAN (RFC 9012 §3.2.1) or NVGRE (§3.2.2) Encapsulation sub-TLV.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct VxlanEncap {
    /// Flags octet as received.
    pub flags: u8,
    /// V bit (0x80): the VN-ID field is present.
    pub v: bool,
    /// M bit (0x40): the MAC Address field is present.
    pub m: bool,
    /// Reserved flag bits (`flags & 0x3F`), ignored on receipt.
    pub reserved_flags: u8,
    /// VN-ID when V=1; `None` when V=0 (disregarded on receipt).
    pub vni: Option<u32>,
    /// MAC Address when M=1; `None` when M=0 (disregarded on receipt).
    pub mac: Option<[u8; 6]>,
    /// Trailing 2-octet Reserved field as received.
    pub reserved: u16,
}

impl VxlanEncap {
    /// Decode a 12-octet VXLAN/NVGRE Encapsulation sub-TLV value.
    pub fn decode(value: &[u8]) -> Option<Self> {
        let bytes: [u8; 12] = value.try_into().ok()?;
        let flags = bytes[0];
        let v = flags & 0x80 != 0;
        let m = flags & 0x40 != 0;
        let vni = ((bytes[1] as u32) << 16) | ((bytes[2] as u32) << 8) | bytes[3] as u32;
        let mac = [bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9]];
        let reserved = u16::from_be_bytes([bytes[10], bytes[11]]);
        Some(Self {
            flags,
            v,
            m,
            reserved_flags: flags & 0x3F,
            vni: v.then_some(vni),
            mac: m.then_some(mac),
            reserved,
        })
    }
}

/// One MPLS label stack entry (RFC 3032, RFC 5462) carried by an MPLS Label
/// Stack sub-TLV (RFC 9012 §3.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MplsLabelStackEntry {
    /// 20-bit label value.
    pub label: u32,
    /// 3-bit Traffic Class.
    pub tc: u8,
    /// S bit as received (parsing derives the stack length from the sub-TLV
    /// length, so this bit is informational only).
    pub bottom_of_stack: bool,
    /// 8-bit TTL.
    pub ttl: u8,
}

impl MplsLabelStackEntry {
    fn from_wire(word: u32) -> Self {
        Self {
            label: word >> 12,
            tc: ((word >> 9) & 0x7) as u8,
            bottom_of_stack: (word & 0x100) != 0,
            ttl: (word & 0xFF) as u8,
        }
    }
}

/// One Segment Routing Global Block range from an Originator SRGB TLV
/// (RFC 8669 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SrgbRange {
    /// First label in the range (24-bit wire field).
    pub first_label: u32,
    /// Number of labels in the range (24-bit wire field).
    pub label_count: u32,
}

/// Decoded Prefix-SID sub-TLV value (RFC 9012 §3.7, carrying RFC 8669 TLVs).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PrefixSid {
    /// Label-Index TLV value when present.
    pub label_index: Option<u32>,
    /// Originator SRGB ranges in TLV order.
    pub srgb: Vec<SrgbRange>,
}

impl PrefixSid {
    /// Decode a Prefix-SID sub-TLV value: a sequence of RFC 8669 TLVs.
    ///
    /// Returns `None` when the value is empty or a TLV does not fit its
    /// declared length. Unknown TLV types are ignored.
    pub fn decode(value: &[u8]) -> Option<Self> {
        if value.is_empty() {
            return None;
        }
        let mut rest = value;
        let mut out = PrefixSid::default();
        while !rest.is_empty() {
            if rest.len() < 3 {
                return None;
            }
            let tlv_type = rest[0];
            let length = u16::from_be_bytes([rest[1], rest[2]]) as usize;
            if rest.len() < 3 + length {
                return None;
            }
            let body = &rest[3..3 + length];
            match tlv_type {
                // Label-Index TLV: Reserved(1) + Flags(2) + Label Index(4).
                1 => {
                    if body.len() != 7 {
                        return None;
                    }
                    if out.label_index.is_none() {
                        out.label_index =
                            Some(u32::from_be_bytes([body[3], body[4], body[5], body[6]]));
                    }
                }
                // Originator SRGB TLV: Flags(2) + n * (6-octet SRGB).
                3 => {
                    if body.len() < 2 || !(body.len() - 2).is_multiple_of(6) {
                        return None;
                    }
                    for chunk in body[2..].as_chunks::<6>().0 {
                        let first_label = u32::from_be_bytes([0, chunk[0], chunk[1], chunk[2]]);
                        let label_count = u32::from_be_bytes([0, chunk[3], chunk[4], chunk[5]]);
                        out.srgb.push(SrgbRange {
                            first_label,
                            label_count,
                        });
                    }
                }
                _ => {}
            }
            rest = &rest[3 + length..];
        }
        Some(out)
    }
}

/// Tunnel Egress Endpoint sub-TLV value (RFC 9012 §3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum TunnelEgressEndpoint {
    /// Address Family 0: the endpoint is the UPDATE next hop.
    NextHop { reserved: u32 },
    /// Address Family 1: IPv4 /32 address.
    Ipv4 { reserved: u32, address: Ipv4Addr },
    /// Address Family 2: IPv6 /128 address.
    Ipv6 { reserved: u32, address: Ipv6Addr },
    /// Any other Address Family: the sub-TLV is unrecognized (§3.1).
    Unrecognized {
        reserved: u32,
        address_family: u16,
        address: Vec<u8>,
    },
}

/// Reason a Tunnel Egress Endpoint sub-TLV value is malformed (RFC 9012 §3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelEgressEndpointError {
    /// Address Family field when the value was long enough to carry one.
    pub address_family: Option<u16>,
    /// Length of the Value field that was received.
    pub length: usize,
    /// Expected Value field length for the address family, when defined.
    pub expected_length: Option<usize>,
}

impl Display for TunnelEgressEndpointError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match (self.address_family, self.expected_length) {
            (Some(afi), Some(expected)) => write!(
                f,
                "Tunnel Egress Endpoint sub-TLV length {} does not match address family {} (expected {})",
                self.length, afi, expected
            ),
            _ => write!(
                f,
                "Tunnel Egress Endpoint sub-TLV length {} is shorter than the 6-octet Reserved + Address Family header",
                self.length
            ),
        }
    }
}

impl TunnelEgressEndpoint {
    /// Decode a Tunnel Egress Endpoint sub-TLV value.
    ///
    /// A value whose length does not match its Address Family (0 -> 6,
    /// 1 -> 10, 2 -> 22) is malformed. Any other Address Family is
    /// represented as [`TunnelEgressEndpoint::Unrecognized`].
    pub fn decode(value: &[u8]) -> Result<Self, TunnelEgressEndpointError> {
        if value.len() < 6 {
            return Err(TunnelEgressEndpointError {
                address_family: None,
                length: value.len(),
                expected_length: None,
            });
        }
        let reserved = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
        let address_family = u16::from_be_bytes([value[4], value[5]]);
        let address = &value[6..];
        match address_family {
            0 => {
                if address.is_empty() {
                    Ok(TunnelEgressEndpoint::NextHop { reserved })
                } else {
                    Err(TunnelEgressEndpointError {
                        address_family: Some(address_family),
                        length: value.len(),
                        expected_length: Some(6),
                    })
                }
            }
            1 => {
                let bytes: [u8; 4] = address.try_into().map_err(|_| TunnelEgressEndpointError {
                    address_family: Some(address_family),
                    length: value.len(),
                    expected_length: Some(10),
                })?;
                Ok(TunnelEgressEndpoint::Ipv4 {
                    reserved,
                    address: Ipv4Addr::from(bytes),
                })
            }
            2 => {
                let bytes: [u8; 16] =
                    address.try_into().map_err(|_| TunnelEgressEndpointError {
                        address_family: Some(address_family),
                        length: value.len(),
                        expected_length: Some(22),
                    })?;
                Ok(TunnelEgressEndpoint::Ipv6 {
                    reserved,
                    address: Ipv6Addr::from(bytes),
                })
            }
            _ => Ok(TunnelEgressEndpoint::Unrecognized {
                reserved,
                address_family,
                address: address.to_vec(),
            }),
        }
    }

    /// The endpoint IP address, or `None` for the next-hop and unrecognized forms.
    pub fn address(&self) -> Option<IpAddr> {
        match self {
            TunnelEgressEndpoint::Ipv4 { address, .. } => Some(IpAddr::V4(*address)),
            TunnelEgressEndpoint::Ipv6 { address, .. } => Some(IpAddr::V6(*address)),
            TunnelEgressEndpoint::NextHop { .. } | TunnelEgressEndpoint::Unrecognized { .. } => {
                None
            }
        }
    }
}

/// Tunnel Encapsulation TLV
#[derive(Debug, PartialEq, Clone, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TunnelEncapTlv {
    pub tunnel_type: TunnelType,
    pub sub_tlvs: Vec<SubTlv>,
}

impl TunnelEncapTlv {
    pub fn new(tunnel_type: TunnelType) -> Self {
        Self {
            tunnel_type,
            sub_tlvs: Vec::new(),
        }
    }

    pub fn add_sub_tlv(&mut self, sub_tlv: SubTlv) {
        self.sub_tlvs.push(sub_tlv);
    }

    fn find_sub_tlv(&self, sub_tlv_type: SubTlvType) -> Option<&SubTlv> {
        self.sub_tlvs
            .iter()
            .find(|tlv| tlv.sub_tlv_type == sub_tlv_type)
    }

    /// Decode the first Tunnel Egress Endpoint sub-TLV (RFC 9012 §3.1).
    pub fn get_tunnel_egress_endpoint_typed(&self) -> Option<TunnelEgressEndpoint> {
        self.find_sub_tlv(SubTlvType::TunnelEgressEndpoint)
            .and_then(|tlv| TunnelEgressEndpoint::decode(&tlv.value).ok())
    }

    /// Get the tunnel egress endpoint address if present.
    ///
    /// Returns `None` when the endpoint is the next hop (Address Family 0),
    /// when the Address Family is unrecognized, or when the sub-TLV is absent
    /// or malformed.
    pub fn get_tunnel_egress_endpoint(&self) -> Option<IpAddr> {
        self.get_tunnel_egress_endpoint_typed()
            .and_then(|endpoint| endpoint.address())
    }

    /// Get the color value from the first Color sub-TLV.
    ///
    /// RFC 9012 §3.4.2: the value is an 8-octet Color Extended Community
    /// (type 0x03, subtype 0x0b, 2-octet Flags, 4-octet Color). A wrong
    /// length or prefix makes the sub-TLV unrecognized, so `None` is returned.
    pub fn get_color(&self) -> Option<u32> {
        let tlv = self.find_sub_tlv(SubTlvType::Color)?;
        let bytes: [u8; 8] = tlv.value.as_slice().try_into().ok()?;
        if bytes[0] == 0x03 && bytes[1] == 0x0b {
            Some(u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]))
        } else {
            None
        }
    }

    /// Get the UDP destination port if present.
    ///
    /// Returns `None` when the tunnel type does not use an outer UDP
    /// encapsulation (RFC 9012 §3.3), or when the port is the malformed
    /// reserved value zero (§3.3.2).
    pub fn get_udp_destination_port(&self) -> Option<u16> {
        if !self.tunnel_type.uses_outer_udp() {
            return None;
        }
        let tlv = self.find_sub_tlv(SubTlvType::UdpDestinationPort)?;
        let bytes: [u8; 2] = tlv.value.as_slice().try_into().ok()?;
        let port = u16::from_be_bytes(bytes);
        (port != 0).then_some(port)
    }

    /// Get the Protocol Type sub-TLV value (an Ethertype).
    ///
    /// Returns `None` for the reserved value 0xFFFF (malformed, §3.4.1) and
    /// when an "X-in-Y" tunnel carries a protocol other than X, which is
    /// ignored (§3.4.1).
    pub fn get_protocol_type(&self) -> Option<u16> {
        let tlv = self.find_sub_tlv(SubTlvType::ProtocolType)?;
        let bytes: [u8; 2] = tlv.value.as_slice().try_into().ok()?;
        let protocol = u16::from_be_bytes(bytes);
        if protocol == 0xFFFF {
            return None;
        }
        match self.tunnel_type.x_in_y_payload_ethertype() {
            Some(expected) if protocol != expected => None,
            _ => Some(protocol),
        }
    }

    /// Get the DS Field sub-TLV value (single octet).
    pub fn get_ds_field(&self) -> Option<u8> {
        let tlv = self.find_sub_tlv(SubTlvType::DsField)?;
        (tlv.value.len() == 1).then(|| tlv.value[0])
    }

    /// Get the preference value if present
    pub fn get_preference(&self) -> Option<u32> {
        let tlv = self.find_sub_tlv(SubTlvType::Preference)?;
        let bytes = tlv.value.get(0..4)?;
        Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Get the GRE key from the Encapsulation sub-TLV of a GRE or MPLS-in-GRE
    /// tunnel (RFC 9012 §3.2.4, §3.2.5).
    pub fn get_gre_key(&self) -> Option<u32> {
        if !matches!(self.tunnel_type, TunnelType::Gre | TunnelType::MplsInGre) {
            return None;
        }
        let tlv = self.find_sub_tlv(SubTlvType::Encapsulation)?;
        let bytes: [u8; 4] = tlv.value.as_slice().try_into().ok()?;
        Some(u32::from_be_bytes(bytes))
    }

    fn get_vxlan_like_encapsulation(&self, tunnel_type: TunnelType) -> Option<VxlanEncap> {
        if self.tunnel_type != tunnel_type {
            return None;
        }
        let tlv = self.find_sub_tlv(SubTlvType::Encapsulation)?;
        VxlanEncap::decode(&tlv.value)
    }

    /// Decode the VXLAN Encapsulation sub-TLV (RFC 9012 §3.2.1).
    pub fn get_vxlan_encapsulation(&self) -> Option<VxlanEncap> {
        self.get_vxlan_like_encapsulation(TunnelType::Vxlan)
    }

    /// Decode the NVGRE Encapsulation sub-TLV (RFC 9012 §3.2.2).
    pub fn get_nvgre_encapsulation(&self) -> Option<VxlanEncap> {
        self.get_vxlan_like_encapsulation(TunnelType::Nvgre)
    }

    /// Effective MAC address for this tunnel (RFC 9012 §4.2).
    ///
    /// The Router's MAC Extended Community (RFC 9135 §8.1) takes precedence
    /// over a MAC carried in the VXLAN or NVGRE Encapsulation sub-TLV when
    /// both are present.
    pub fn get_effective_mac(&self, communities: &[ExtendedCommunity]) -> Option<[u8; 6]> {
        communities
            .iter()
            .find_map(ExtendedCommunity::router_mac)
            .or_else(|| self.get_vxlan_like_encapsulation(TunnelType::Vxlan)?.mac)
            .or_else(|| self.get_vxlan_like_encapsulation(TunnelType::Nvgre)?.mac)
    }

    /// Get the Embedded Label Handling sub-TLV value.
    ///
    /// Returns `None` for values other than 1 or 2 (malformed, §3.5), and when
    /// the tunnel type has no virtual network identifier in its encapsulation
    /// header (disregarded, §3.5).
    pub fn get_embedded_label_handling(&self) -> Option<u8> {
        if !self.tunnel_type.has_virtual_network_identifier() {
            return None;
        }
        let tlv = self.find_sub_tlv(SubTlvType::EmbeddedLabelHandling)?;
        if tlv.value.len() != 1 || !matches!(tlv.value[0], 1 | 2) {
            return None;
        }
        Some(tlv.value[0])
    }

    /// Decode the first MPLS Label Stack sub-TLV (RFC 9012 §3.6).
    ///
    /// Entries are returned in wire order (topmost first). The entry count is
    /// the sub-TLV length divided by 4; the S bit is ignored for framing.
    pub fn get_mpls_label_stack(&self) -> Option<Vec<MplsLabelStackEntry>> {
        let tlv = self.find_sub_tlv(SubTlvType::MplsLabelStack)?;
        if !tlv.value.len().is_multiple_of(4) {
            return None;
        }
        Some(
            tlv.value
                .as_chunks::<4>()
                .0
                .iter()
                .map(|chunk| {
                    MplsLabelStackEntry::from_wire(u32::from_be_bytes([
                        chunk[0], chunk[1], chunk[2], chunk[3],
                    ]))
                })
                .collect(),
        )
    }

    /// Decode the first Prefix-SID sub-TLV (RFC 9012 §3.7).
    pub fn get_prefix_sid(&self) -> Option<PrefixSid> {
        let tlv = self.find_sub_tlv(SubTlvType::PrefixSid)?;
        PrefixSid::decode(&tlv.value)
    }
}

/// BGP Tunnel Encapsulation Attribute
#[derive(Debug, PartialEq, Clone, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TunnelEncapAttribute {
    pub tunnel_tlvs: Vec<TunnelEncapTlv>,
}

impl TunnelEncapAttribute {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_tunnel_tlv(&mut self, tlv: TunnelEncapTlv) {
        self.tunnel_tlvs.push(tlv);
    }

    /// Get all tunnel TLVs of a specific type
    pub fn get_tunnels_by_type(&self, tunnel_type: TunnelType) -> Vec<&TunnelEncapTlv> {
        self.tunnel_tlvs
            .iter()
            .filter(|tlv| tlv.tunnel_type == tunnel_type)
            .collect()
    }

    /// Check if the attribute contains any tunnel of the specified type
    pub fn has_tunnel_type(&self, tunnel_type: TunnelType) -> bool {
        self.tunnel_tlvs
            .iter()
            .any(|tlv| tlv.tunnel_type == tunnel_type)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn color_value(color: u32) -> Vec<u8> {
        let mut value = vec![0x03, 0x0b, 0x00, 0x00];
        value.extend_from_slice(&color.to_be_bytes());
        value
    }

    #[test]
    fn test_tunnel_type_conversion() {
        assert_eq!(u16::from(TunnelType::Vxlan), 8);
        assert_eq!(u16::from(TunnelType::Nvgre), 9);
        assert_eq!(u16::from(TunnelType::SrPolicy), 15);
        assert_eq!(u16::from(TunnelType::Geneve), 19);
    }

    #[test]
    fn test_sub_tlv_type_conversion() {
        assert_eq!(u8::from(SubTlvType::Color), 4);
        assert_eq!(u8::from(SubTlvType::TunnelEgressEndpoint), 6);
        assert_eq!(u8::from(SubTlvType::UdpDestinationPort), 8);
        assert_eq!(u8::from(SubTlvType::SegmentList), 128);
    }

    #[test]
    fn test_unknown_type_codes_are_preserved() {
        assert_eq!(TunnelType::from(999u16), TunnelType::Unknown(999));
        assert_eq!(u16::from(TunnelType::Unknown(999)), 999);
        assert_eq!(SubTlvType::from(200u8), SubTlvType::Unknown(200));
        assert_eq!(u8::from(SubTlvType::Unknown(200)), 200);
    }

    #[test]
    fn test_tunnel_encap_tlv_creation() {
        let mut tlv = TunnelEncapTlv::new(TunnelType::Vxlan);

        // Add a color sub-TLV (RFC 9012 §3.4.2: 8-octet Color Extended Community)
        let color_sub_tlv = SubTlv::new(SubTlvType::Color, color_value(100));
        tlv.add_sub_tlv(color_sub_tlv);

        // Add a UDP port sub-TLV
        let udp_port_sub_tlv = SubTlv::new(SubTlvType::UdpDestinationPort, vec![0x12, 0xB5]); // port 4789
        tlv.add_sub_tlv(udp_port_sub_tlv);

        assert_eq!(tlv.tunnel_type, TunnelType::Vxlan);
        assert_eq!(tlv.sub_tlvs.len(), 2);
        assert_eq!(tlv.get_color(), Some(100));
        assert_eq!(tlv.get_udp_destination_port(), Some(4789));
    }

    #[test]
    fn test_tunnel_encap_attribute() {
        let mut attr = TunnelEncapAttribute::new();

        let mut vxlan_tlv = TunnelEncapTlv::new(TunnelType::Vxlan);
        vxlan_tlv.add_sub_tlv(SubTlv::new(SubTlvType::Color, color_value(100)));

        let mut gre_tlv = TunnelEncapTlv::new(TunnelType::Gre);
        gre_tlv.add_sub_tlv(SubTlv::new(SubTlvType::Color, color_value(200)));

        attr.add_tunnel_tlv(vxlan_tlv);
        attr.add_tunnel_tlv(gre_tlv);

        assert_eq!(attr.tunnel_tlvs.len(), 2);
        assert!(attr.has_tunnel_type(TunnelType::Vxlan));
        assert!(attr.has_tunnel_type(TunnelType::Gre));
        assert!(!attr.has_tunnel_type(TunnelType::Nvgre));

        let vxlan_tunnels = attr.get_tunnels_by_type(TunnelType::Vxlan);
        assert_eq!(vxlan_tunnels.len(), 1);
        assert_eq!(vxlan_tunnels[0].get_color(), Some(100));
    }

    #[test]
    fn test_tunnel_egress_endpoint_parsing() {
        let mut tlv = TunnelEncapTlv::new(TunnelType::Vxlan);

        // RFC 9012 §3.1 IPv4 endpoint: Reserved(4) + AFI=1(2) + IPv4(4)
        let ipv4_endpoint = SubTlv::new(
            SubTlvType::TunnelEgressEndpoint,
            vec![0, 0, 0, 0, 0, 1, 192, 168, 1, 1],
        );
        tlv.add_sub_tlv(ipv4_endpoint);

        if let Some(IpAddr::V4(addr)) = tlv.get_tunnel_egress_endpoint() {
            assert_eq!(addr, Ipv4Addr::new(192, 168, 1, 1));
        } else {
            panic!("Expected IPv4 address");
        }

        assert_eq!(
            tlv.get_tunnel_egress_endpoint_typed(),
            Some(TunnelEgressEndpoint::Ipv4 {
                reserved: 0,
                address: Ipv4Addr::new(192, 168, 1, 1),
            })
        );
    }

    #[test]
    fn test_sub_tlv_creation() {
        let sub_tlv = SubTlv::new(SubTlvType::Color, color_value(100));
        assert_eq!(sub_tlv.sub_tlv_type, SubTlvType::Color);
        assert_eq!(sub_tlv.value.len(), 8);
    }

    #[test]
    #[cfg(feature = "serde")]
    fn test_serde_serialization() {
        let mut attr = TunnelEncapAttribute::new();
        let mut tlv = TunnelEncapTlv::new(TunnelType::Vxlan);
        tlv.add_sub_tlv(SubTlv::new(SubTlvType::Color, color_value(100)));
        attr.add_tunnel_tlv(tlv);

        let serialized = serde_json::to_string(&attr).unwrap();
        let deserialized: TunnelEncapAttribute = serde_json::from_str(&serialized).unwrap();

        assert_eq!(attr, deserialized);
    }
}
