//! Typed decoding of the BGP Prefix-SID attribute value (attribute type 40).
//!
//! The attribute is a sequence of 1-octet-type / 2-octet-length TLVs
//! (RFC 8669 §3). RFC 8669 defines the Label-Index TLV (type 1) and the
//! Originator SRGB TLV (type 3); RFC 9252 adds the SRv6 L3 Service TLV
//! (type 5) and SRv6 L2 Service TLV (type 6), each carrying a list of
//! SRv6 Service Sub-TLVs (SID Information, type 1), which in turn carry
//! SRv6 Service Data Sub-Sub-TLVs (SID Structure, type 1).
//!
//! [`BgpPrefixSidAttribute`] keeps the framed TLVs verbatim in `tlvs` so
//! unknown TLV types and their values re-encode byte-for-byte. The typed
//! accessors decode the known TLVs on demand; for a recognized TLV that
//! appears more than once the first occurrence is used (RFC 8669 §6,
//! RFC 9252 §7).

use crate::models::SrgbRange;
use std::fmt::{Display, Formatter};
use std::net::Ipv6Addr;

/// SRv6 Endpoint Behavior codepoints from the IANA "SRv6 Endpoint Behaviors"
/// registry (RFC 8986 §10.2; RFC 9252 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Srv6EndpointBehavior {
    /// End (codepoint 1)
    End,
    /// End.X (codepoint 5)
    EndX,
    /// End.T (codepoint 9)
    EndT,
    /// End.B6.Encaps (codepoint 14)
    EndB6Encaps,
    /// End.BM (codepoint 15)
    EndBm,
    /// End.DX6 (codepoint 16)
    EndDx6,
    /// End.DX4 (codepoint 17)
    EndDx4,
    /// End.DT6 (codepoint 18)
    EndDt6,
    /// End.DT4 (codepoint 19)
    EndDt4,
    /// End.DT46 (codepoint 20)
    EndDt46,
    /// End.DX2 (codepoint 21)
    EndDx2,
    /// End.DX2V (codepoint 22)
    EndDx2V,
    /// End.DT2U (codepoint 23)
    EndDt2U,
    /// End.DT2M (codepoint 24; takes the optional Arg.FE2 argument)
    EndDt2M,
    /// End.B6.Encaps.Red (codepoint 27)
    EndB6EncapsRed,
    /// Opaque (codepoint 0xFFFF): the advertising router abstracts the
    /// locally instantiated behavior (RFC 9252 §3.1).
    Opaque,
    /// Any other codepoint, preserved verbatim.
    Unknown(u16),
}

impl From<u16> for Srv6EndpointBehavior {
    fn from(value: u16) -> Self {
        match value {
            1 => Srv6EndpointBehavior::End,
            5 => Srv6EndpointBehavior::EndX,
            9 => Srv6EndpointBehavior::EndT,
            14 => Srv6EndpointBehavior::EndB6Encaps,
            15 => Srv6EndpointBehavior::EndBm,
            16 => Srv6EndpointBehavior::EndDx6,
            17 => Srv6EndpointBehavior::EndDx4,
            18 => Srv6EndpointBehavior::EndDt6,
            19 => Srv6EndpointBehavior::EndDt4,
            20 => Srv6EndpointBehavior::EndDt46,
            21 => Srv6EndpointBehavior::EndDx2,
            22 => Srv6EndpointBehavior::EndDx2V,
            23 => Srv6EndpointBehavior::EndDt2U,
            24 => Srv6EndpointBehavior::EndDt2M,
            27 => Srv6EndpointBehavior::EndB6EncapsRed,
            0xFFFF => Srv6EndpointBehavior::Opaque,
            other => Srv6EndpointBehavior::Unknown(other),
        }
    }
}

impl From<Srv6EndpointBehavior> for u16 {
    fn from(value: Srv6EndpointBehavior) -> Self {
        match value {
            Srv6EndpointBehavior::End => 1,
            Srv6EndpointBehavior::EndX => 5,
            Srv6EndpointBehavior::EndT => 9,
            Srv6EndpointBehavior::EndB6Encaps => 14,
            Srv6EndpointBehavior::EndBm => 15,
            Srv6EndpointBehavior::EndDx6 => 16,
            Srv6EndpointBehavior::EndDx4 => 17,
            Srv6EndpointBehavior::EndDt6 => 18,
            Srv6EndpointBehavior::EndDt4 => 19,
            Srv6EndpointBehavior::EndDt46 => 20,
            Srv6EndpointBehavior::EndDx2 => 21,
            Srv6EndpointBehavior::EndDx2V => 22,
            Srv6EndpointBehavior::EndDt2U => 23,
            Srv6EndpointBehavior::EndDt2M => 24,
            Srv6EndpointBehavior::EndB6EncapsRed => 27,
            Srv6EndpointBehavior::Opaque => 0xFFFF,
            Srv6EndpointBehavior::Unknown(code) => code,
        }
    }
}

impl Srv6EndpointBehavior {
    /// Whether the behavior definition accepts an SRv6 SID argument.
    ///
    /// Returns `Some(true)` for End.DT2M (which takes the optional Arg.FE2
    /// argument, RFC 8986 §4.12), `Some(false)` for known behaviors whose
    /// definition has no argument (AL MUST be 0, RFC 9252 §3.2.1), and
    /// `None` for unrecognized or opaque behaviors whose argument
    /// applicability the receiver cannot validate (RFC 9252 §3.2.1).
    pub fn supports_arguments(self) -> Option<bool> {
        match self {
            Srv6EndpointBehavior::EndDt2M => Some(true),
            Srv6EndpointBehavior::End
            | Srv6EndpointBehavior::EndX
            | Srv6EndpointBehavior::EndT
            | Srv6EndpointBehavior::EndB6Encaps
            | Srv6EndpointBehavior::EndBm
            | Srv6EndpointBehavior::EndDx6
            | Srv6EndpointBehavior::EndDx4
            | Srv6EndpointBehavior::EndDt6
            | Srv6EndpointBehavior::EndDt4
            | Srv6EndpointBehavior::EndDt46
            | Srv6EndpointBehavior::EndDx2
            | Srv6EndpointBehavior::EndDx2V
            | Srv6EndpointBehavior::EndDt2U
            | Srv6EndpointBehavior::EndB6EncapsRed => Some(false),
            Srv6EndpointBehavior::Opaque | Srv6EndpointBehavior::Unknown(_) => None,
        }
    }
}

impl Display for Srv6EndpointBehavior {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Srv6EndpointBehavior::End => write!(f, "End"),
            Srv6EndpointBehavior::EndX => write!(f, "End.X"),
            Srv6EndpointBehavior::EndT => write!(f, "End.T"),
            Srv6EndpointBehavior::EndB6Encaps => write!(f, "End.B6.Encaps"),
            Srv6EndpointBehavior::EndBm => write!(f, "End.BM"),
            Srv6EndpointBehavior::EndDx6 => write!(f, "End.DX6"),
            Srv6EndpointBehavior::EndDx4 => write!(f, "End.DX4"),
            Srv6EndpointBehavior::EndDt6 => write!(f, "End.DT6"),
            Srv6EndpointBehavior::EndDt4 => write!(f, "End.DT4"),
            Srv6EndpointBehavior::EndDt46 => write!(f, "End.DT46"),
            Srv6EndpointBehavior::EndDx2 => write!(f, "End.DX2"),
            Srv6EndpointBehavior::EndDx2V => write!(f, "End.DX2V"),
            Srv6EndpointBehavior::EndDt2U => write!(f, "End.DT2U"),
            Srv6EndpointBehavior::EndDt2M => write!(f, "End.DT2M"),
            Srv6EndpointBehavior::EndB6EncapsRed => write!(f, "End.B6.Encaps.Red"),
            Srv6EndpointBehavior::Opaque => write!(f, "Opaque"),
            Srv6EndpointBehavior::Unknown(code) => write!(f, "Unknown(0x{code:04x})"),
        }
    }
}

/// Decoded Label-Index TLV value (RFC 8669 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct LabelIndexTlv {
    /// Reserved octet as received (ignored on receipt).
    pub reserved: u8,
    /// Flags field as received (ignored on receipt).
    pub flags: u16,
    /// 32-bit label index in the SRGB space.
    pub label_index: u32,
}

impl LabelIndexTlv {
    /// Decode a 7-octet Label-Index TLV value.
    pub fn decode(value: &[u8]) -> Option<Self> {
        let bytes: [u8; 7] = value.try_into().ok()?;
        Some(Self {
            reserved: bytes[0],
            flags: u16::from_be_bytes([bytes[1], bytes[2]]),
            label_index: u32::from_be_bytes([bytes[3], bytes[4], bytes[5], bytes[6]]),
        })
    }
}

/// Decoded Originator SRGB TLV value (RFC 8669 §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct OriginatorSrgbTlv {
    /// Flags field as received (ignored on receipt).
    pub flags: u16,
    /// SRGB ranges in TLV order; each range is a 3-octet first label plus
    /// a 3-octet label count.
    pub ranges: Vec<SrgbRange>,
}

impl OriginatorSrgbTlv {
    /// Decode an Originator SRGB TLV value: 2-octet Flags followed by a
    /// non-zero number of 6-octet SRGB entries.
    pub fn decode(value: &[u8]) -> Option<Self> {
        if value.len() < 8 || !(value.len() - 2).is_multiple_of(6) {
            return None;
        }
        let flags = u16::from_be_bytes([value[0], value[1]]);
        let ranges = value[2..]
            .as_chunks::<6>()
            .0
            .iter()
            .map(|chunk| SrgbRange {
                first_label: u32::from_be_bytes([0, chunk[0], chunk[1], chunk[2]]),
                label_count: u32::from_be_bytes([0, chunk[3], chunk[4], chunk[5]]),
            })
            .collect();
        Some(Self { flags, ranges })
    }
}

/// Decoded SRv6 SID Structure Sub-Sub-TLV value (RFC 9252 §3.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Srv6SidStructure {
    /// Locator Block Length in bits.
    pub locator_block_length: u8,
    /// Locator Node Length in bits.
    pub locator_node_length: u8,
    /// Function Length in bits.
    pub function_length: u8,
    /// Argument Length in bits.
    pub argument_length: u8,
    /// Transposition Length in bits.
    pub transposition_length: u8,
    /// Transposition Offset in bits from the most significant SID bit.
    pub transposition_offset: u8,
}

impl Srv6SidStructure {
    /// Decode a 6-octet SRv6 SID Structure Sub-Sub-TLV value.
    pub fn decode(value: &[u8]) -> Option<Self> {
        let bytes: [u8; 6] = value.try_into().ok()?;
        Some(Self {
            locator_block_length: bytes[0],
            locator_node_length: bytes[1],
            function_length: bytes[2],
            argument_length: bytes[3],
            transposition_length: bytes[4],
            transposition_offset: bytes[5],
        })
    }

    /// Sum of the Locator Block, Locator Node, Function and Argument lengths.
    pub fn total_length(self) -> u16 {
        u16::from(self.locator_block_length)
            + u16::from(self.locator_node_length)
            + u16::from(self.function_length)
            + u16::from(self.argument_length)
    }

    /// Sum of Transposition Offset and Transposition Length.
    pub fn transposition_end(self) -> u16 {
        u16::from(self.transposition_offset) + u16::from(self.transposition_length)
    }
}

/// One SRv6 Service Data Sub-Sub-TLV (RFC 9252 §3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Srv6ServiceDataSubSubTlv {
    /// SRv6 SID Structure Sub-Sub-TLV (type 1, 6-octet value).
    SidStructure(Srv6SidStructure),
    /// Any other type, or a type 1 whose length is not 6 octets, kept raw.
    Unknown {
        sub_sub_tlv_type: u8,
        value: Vec<u8>,
    },
}

/// Decoded SRv6 SID Information Sub-TLV (RFC 9252 §3.1, type 1).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Srv6SidInformation {
    /// RESERVED1 octet as received (ignored on receipt).
    pub reserved1: u8,
    /// 16-octet SRv6 SID value.
    pub sid: Ipv6Addr,
    /// SRv6 Service SID Flags as received (ignored on receipt).
    pub flags: u8,
    /// Decoded SRv6 Endpoint Behavior codepoint.
    pub endpoint_behavior: Srv6EndpointBehavior,
    /// RESERVED2 octet as received (ignored on receipt).
    pub reserved2: u8,
    /// SRv6 Service Data Sub-Sub-TLVs in wire order.
    pub sub_sub_tlvs: Vec<Srv6ServiceDataSubSubTlv>,
}

impl Srv6SidInformation {
    /// Decode an SRv6 SID Information Sub-TLV value (fixed 21 octets
    /// followed by zero or more Sub-Sub-TLVs).
    pub fn decode(value: &[u8]) -> Result<Self, String> {
        if value.len() < 21 {
            return Err(format!(
                "SRv6 SID Information Sub-TLV length {} is less than the minimum 21",
                value.len()
            ));
        }
        let reserved1 = value[0];
        let mut sid_bytes = [0u8; 16];
        sid_bytes.copy_from_slice(&value[1..17]);
        let sid = Ipv6Addr::from(sid_bytes);
        let flags = value[17];
        let behavior_code = u16::from_be_bytes([value[18], value[19]]);
        let reserved2 = value[20];

        let mut rest = &value[21..];
        let mut sub_sub_tlvs = Vec::new();
        while !rest.is_empty() {
            if rest.len() < 3 {
                return Err(format!(
                    "SRv6 SID Information Sub-TLV ends with {} octet(s) that cannot form a Sub-Sub-TLV header",
                    rest.len()
                ));
            }
            let sub_sub_tlv_type = rest[0];
            let length = u16::from_be_bytes([rest[1], rest[2]]) as usize;
            if rest.len() - 3 < length {
                return Err(format!(
                    "Sub-Sub-TLV type {sub_sub_tlv_type} length {length} overruns the SRv6 SID Information Sub-TLV ({} octet(s) remaining)",
                    rest.len() - 3
                ));
            }
            let body = &rest[3..3 + length];
            rest = &rest[3 + length..];
            match (sub_sub_tlv_type, Srv6SidStructure::decode(body)) {
                (1, Some(structure)) => {
                    sub_sub_tlvs.push(Srv6ServiceDataSubSubTlv::SidStructure(structure));
                }
                _ => sub_sub_tlvs.push(Srv6ServiceDataSubSubTlv::Unknown {
                    sub_sub_tlv_type,
                    value: body.to_vec(),
                }),
            }
        }

        Ok(Self {
            reserved1,
            sid,
            flags,
            endpoint_behavior: Srv6EndpointBehavior::from(behavior_code),
            reserved2,
            sub_sub_tlvs,
        })
    }

    /// The SRv6 Endpoint Behavior codepoint as carried on the wire.
    pub fn endpoint_behavior_code(&self) -> u16 {
        self.endpoint_behavior.into()
    }

    /// The first SRv6 SID Structure Sub-Sub-TLV (type 1), if present and
    /// 6 octets long.
    pub fn sid_structure(&self) -> Option<&Srv6SidStructure> {
        self.sub_sub_tlvs.iter().find_map(|tlv| match tlv {
            Srv6ServiceDataSubSubTlv::SidStructure(structure) => Some(structure),
            Srv6ServiceDataSubSubTlv::Unknown { .. } => None,
        })
    }

    /// Whether a receiver MUST ignore this SID because its Endpoint Behavior
    /// is unknown (or opaque) and its SID Structure advertises a non-zero
    /// Argument Length (RFC 9252 §3.2.1).
    pub fn is_ignored(&self) -> bool {
        self.endpoint_behavior.supports_arguments().is_none()
            && self
                .sid_structure()
                .is_some_and(|structure| structure.argument_length != 0)
    }

    /// Reconstruct the full SRv6 SID by placing the `label` value's low
    /// Transposition Length bits at the Transposition Offset.
    ///
    /// Used for the EVPN A-D per ES transposition encoding (RFC 9252 §4,
    /// §6.1.1): the SID value in the SRv6 L2 Service TLV is zero and the
    /// Argument is carried in the ESI Label extended community. Returns
    /// `None` when there is no SID Structure or the transposition fields
    /// are unusable (length 0 or beyond 128 bits).
    pub fn reconstruct_sid_with_label(&self, label: u32) -> Option<Ipv6Addr> {
        let structure = self.sid_structure()?;
        let length = u32::from(structure.transposition_length);
        let offset = u32::from(structure.transposition_offset);
        if length == 0 || offset + length > 128 {
            return None;
        }
        let mask = if length >= 32 {
            u32::MAX
        } else {
            (1u32 << length) - 1
        };
        let bits = u128::from(label & mask) << (128 - offset - length);
        Some(Ipv6Addr::from(u128::from(self.sid) | bits))
    }
}

/// One SRv6 Service Sub-TLV (RFC 9252 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Srv6ServiceSubTlv {
    /// SRv6 SID Information Sub-TLV (type 1).
    SidInformation(Srv6SidInformation),
    /// Any other Sub-TLV type, kept raw.
    Unknown { sub_tlv_type: u8, value: Vec<u8> },
}

/// Decoded SRv6 L3/L2 Service TLV (RFC 9252 §2, TLV type 5 or 6).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Srv6ServiceTlv {
    /// RESERVED octet as received (ignored on receipt).
    pub reserved: u8,
    /// SRv6 Service Sub-TLVs in wire order.
    pub sub_tlvs: Vec<Srv6ServiceSubTlv>,
}

impl Srv6ServiceTlv {
    /// Decode an SRv6 Service TLV value: a 1-octet RESERVED field followed
    /// by Sub-TLVs. Returns a structural error when the value is empty, a
    /// Sub-TLV header does not fit, a Sub-TLV length overruns the TLV, or
    /// a SID Information Sub-TLV is malformed (RFC 9252 §7).
    pub fn decode(value: &[u8]) -> Result<Self, String> {
        let (&reserved, mut rest) = value.split_first().ok_or_else(|| {
            "SRv6 Service TLV length 0 is less than the minimum length 1".to_string()
        })?;
        let mut sub_tlvs = Vec::new();
        while !rest.is_empty() {
            if rest.len() < 3 {
                return Err(format!(
                    "SRv6 Service TLV ends with {} octet(s) that cannot form a Sub-TLV header",
                    rest.len()
                ));
            }
            let sub_tlv_type = rest[0];
            let length = u16::from_be_bytes([rest[1], rest[2]]) as usize;
            if rest.len() - 3 < length {
                return Err(format!(
                    "Sub-TLV type {sub_tlv_type} length {length} overruns the SRv6 Service TLV ({} octet(s) remaining)",
                    rest.len() - 3
                ));
            }
            let body = &rest[3..3 + length];
            rest = &rest[3 + length..];
            if sub_tlv_type == 1 {
                let info = Srv6SidInformation::decode(body)?;
                sub_tlvs.push(Srv6ServiceSubTlv::SidInformation(info));
            } else {
                sub_tlvs.push(Srv6ServiceSubTlv::Unknown {
                    sub_tlv_type,
                    value: body.to_vec(),
                });
            }
        }
        Ok(Self { reserved, sub_tlvs })
    }

    /// All SRv6 SID Information Sub-TLVs in wire order.
    pub fn sid_informations(&self) -> Vec<&Srv6SidInformation> {
        self.sub_tlvs
            .iter()
            .filter_map(|tlv| match tlv {
                Srv6ServiceSubTlv::SidInformation(info) => Some(info),
                Srv6ServiceSubTlv::Unknown { .. } => None,
            })
            .collect()
    }

    /// The first SRv6 SID Information Sub-TLV (RFC 9252 §3.1: when multiple
    /// instances are present, the SRv6 SID from the first is used).
    pub fn sid_information(&self) -> Option<&Srv6SidInformation> {
        self.sub_tlvs.iter().find_map(|tlv| match tlv {
            Srv6ServiceSubTlv::SidInformation(info) => Some(info),
            Srv6ServiceSubTlv::Unknown { .. } => None,
        })
    }

    /// The first SRv6 SID Information Sub-TLV the receiver does not ignore
    /// (skips SIDs ignored for unknown behavior with arguments, §3.2.1).
    pub fn effective_sid_information(&self) -> Option<&Srv6SidInformation> {
        self.sub_tlvs.iter().find_map(|tlv| match tlv {
            Srv6ServiceSubTlv::SidInformation(info) if !info.is_ignored() => Some(info),
            _ => None,
        })
    }
}

impl crate::models::BgpPrefixSidAttribute {
    /// First TLV of the given type, in wire order.
    pub fn get_tlv(&self, tlv_type: u8) -> Option<&crate::models::RawTlv8Ext> {
        self.tlvs.iter().find(|tlv| tlv.tlv_type == tlv_type)
    }

    /// Decoded Label-Index TLV (type 1) when present and 7 octets long.
    pub fn get_label_index_tlv(&self) -> Option<LabelIndexTlv> {
        let tlv = self.get_tlv(1)?;
        LabelIndexTlv::decode(&tlv.value)
    }

    /// 32-bit label index from the Label-Index TLV (type 1), if present
    /// and well formed.
    pub fn get_label_index(&self) -> Option<u32> {
        self.get_label_index_tlv().map(|tlv| tlv.label_index)
    }

    /// Decoded Originator SRGB TLV (type 3) when present and well formed.
    pub fn get_originator_srgb_tlv(&self) -> Option<OriginatorSrgbTlv> {
        let tlv = self.get_tlv(3)?;
        OriginatorSrgbTlv::decode(&tlv.value)
    }

    /// SRGB ranges from the Originator SRGB TLV (type 3), if present and
    /// well formed.
    pub fn originator_srgb(&self) -> Option<Vec<SrgbRange>> {
        self.get_originator_srgb_tlv().map(|tlv| tlv.ranges)
    }

    /// Decoded first SRv6 L3 Service TLV (type 5), if present and well
    /// formed. Later instances are ignored (RFC 9252 §7).
    pub fn srv6_l3_service(&self) -> Option<Srv6ServiceTlv> {
        let tlv = self.get_tlv(5)?;
        Srv6ServiceTlv::decode(&tlv.value).ok()
    }

    /// Decoded first SRv6 L2 Service TLV (type 6), if present and well
    /// formed. Later instances are ignored (RFC 9252 §7).
    pub fn srv6_l2_service(&self) -> Option<Srv6ServiceTlv> {
        let tlv = self.get_tlv(6)?;
        Srv6ServiceTlv::decode(&tlv.value).ok()
    }

    /// All decoded SRv6 Service TLVs (types 5 and 6) in wire order.
    pub fn srv6_service_tlvs(&self) -> Vec<Srv6ServiceTlv> {
        self.tlvs
            .iter()
            .filter(|tlv| matches!(tlv.tlv_type, 5 | 6))
            .filter_map(|tlv| Srv6ServiceTlv::decode(&tlv.value).ok())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_endpoint_behavior_conversion() {
        assert_eq!(Srv6EndpointBehavior::from(19), Srv6EndpointBehavior::EndDt4);
        assert_eq!(u16::from(Srv6EndpointBehavior::EndDt4), 19);
        assert_eq!(
            Srv6EndpointBehavior::from(0xFFFF),
            Srv6EndpointBehavior::Opaque
        );
        assert_eq!(
            Srv6EndpointBehavior::from(0x1234),
            Srv6EndpointBehavior::Unknown(0x1234)
        );
        assert_eq!(u16::from(Srv6EndpointBehavior::Unknown(0x1234)), 0x1234);
        assert_eq!(
            Srv6EndpointBehavior::EndDt2M.supports_arguments(),
            Some(true)
        );
        assert_eq!(
            Srv6EndpointBehavior::EndDx2.supports_arguments(),
            Some(false)
        );
        assert_eq!(Srv6EndpointBehavior::Unknown(1).supports_arguments(), None);
    }

    #[test]
    fn test_sid_structure_and_transposition_checks() {
        let structure = Srv6SidStructure::decode(&[32, 16, 16, 0, 16, 64]).unwrap();
        assert_eq!(structure.total_length(), 64);
        assert_eq!(structure.transposition_end(), 80);
        assert!(Srv6SidStructure::decode(&[0; 5]).is_none());
    }

    #[test]
    fn test_sid_information_is_ignored_for_unknown_behavior_with_argument() {
        let info = Srv6SidInformation {
            reserved1: 0,
            sid: Ipv6Addr::LOCALHOST,
            flags: 0,
            endpoint_behavior: Srv6EndpointBehavior::Unknown(0x1234),
            reserved2: 0,
            sub_sub_tlvs: vec![Srv6ServiceDataSubSubTlv::SidStructure(Srv6SidStructure {
                locator_block_length: 32,
                locator_node_length: 16,
                function_length: 16,
                argument_length: 16,
                transposition_length: 0,
                transposition_offset: 0,
            })],
        };
        assert!(info.is_ignored());
        let without_argument = Srv6SidInformation {
            endpoint_behavior: Srv6EndpointBehavior::Unknown(0x1234),
            sub_sub_tlvs: vec![Srv6ServiceDataSubSubTlv::SidStructure(Srv6SidStructure {
                argument_length: 0,
                ..match &info.sub_sub_tlvs[0] {
                    Srv6ServiceDataSubSubTlv::SidStructure(structure) => *structure,
                    Srv6ServiceDataSubSubTlv::Unknown { .. } => unreachable!(),
                }
            })],
            ..info.clone()
        };
        assert!(!without_argument.is_ignored());
    }

    #[test]
    fn test_reconstruct_sid_with_transposed_label() {
        let info = Srv6SidInformation {
            reserved1: 0,
            sid: Ipv6Addr::UNSPECIFIED,
            flags: 0,
            endpoint_behavior: Srv6EndpointBehavior::EndDt2M,
            reserved2: 0,
            sub_sub_tlvs: vec![Srv6ServiceDataSubSubTlv::SidStructure(Srv6SidStructure {
                locator_block_length: 32,
                locator_node_length: 16,
                function_length: 16,
                argument_length: 24,
                transposition_length: 24,
                transposition_offset: 64,
            })],
        };
        let sid = info.reconstruct_sid_with_label(0x00AB_CDEF).unwrap();
        assert_eq!(u128::from(sid), 0x00AB_CDEFu128 << 40);
    }
}
