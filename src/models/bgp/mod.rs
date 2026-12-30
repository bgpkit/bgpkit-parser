//! BGP messages and relevant structs.

pub mod attributes;
pub mod capabilities;
pub use capabilities::BgpRole;
pub mod community;
pub mod elem;
pub mod error;
pub mod evpn;
pub mod flowspec;
pub mod linkstate;
pub mod orf;
pub mod prefix_sid;
pub mod tunnel_encap;

pub use attributes::*;
pub use community::*;
pub use elem::*;
pub use error::*;
pub use evpn::*;
pub use flowspec::*;
pub use linkstate::*;
pub use orf::*;
pub use prefix_sid::*;
pub use tunnel_encap::*;

use crate::models::network::*;
use capabilities::{
    AddPathCapability, BgpCapabilityType, BgpExtendedMessageCapability, BgpRoleCapability,
    BgpsecCapability, EnhancedRouteRefreshCapability, ExtendedNextHopCapability,
    FourOctetAsCapability, GracefulRestartCapability, LongLivedGracefulRestartCapability,
    MultiprotocolExtensionsCapability, RouteRefreshCapability,
};
use num_enum::{IntoPrimitive, TryFromPrimitive};
use std::net::Ipv4Addr;

pub type BgpIdentifier = Ipv4Addr;

#[allow(non_camel_case_types)]
#[derive(Debug, TryFromPrimitive, IntoPrimitive, Copy, Clone, PartialEq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(u8)]
pub enum BgpMessageType {
    OPEN = 1,
    UPDATE = 2,
    NOTIFICATION = 3,
    KEEPALIVE = 4,
    ROUTE_REFRESH = 5,
}

// https://tools.ietf.org/html/rfc4271#section-4
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum BgpMessage {
    Open(BgpOpenMessage),
    Update(BgpUpdateMessage),
    Notification(BgpNotificationMessage),
    KeepAlive,
    RouteRefresh(BgpRouteRefreshMessage),
}

impl BgpMessage {
    pub const fn msg_type(&self) -> BgpMessageType {
        match self {
            BgpMessage::Open(_) => BgpMessageType::OPEN,
            BgpMessage::Update(_) => BgpMessageType::UPDATE,
            BgpMessage::Notification(_) => BgpMessageType::NOTIFICATION,
            BgpMessage::KeepAlive => BgpMessageType::KEEPALIVE,
            BgpMessage::RouteRefresh(_) => BgpMessageType::ROUTE_REFRESH,
        }
    }
}

/// BGP ROUTE-REFRESH Message - RFC 2918
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
///  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///  |          AFI                  |    Res./Subt. |     SAFI      |
///  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
///
/// AFI and SAFI are kept as raw integers so refreshes for address families
/// outside the [Afi]/[Safi] enums still parse and re-encode byte-for-byte.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BgpRouteRefreshMessage {
    pub afi: u16,
    /// Reserved in RFC 2918; message subtype in RFC 7313
    /// (0 = normal route refresh, 1 = BoRR, 2 = EoRR).
    pub subtype: u8,
    pub safi: u8,
    /// Trailing bytes such as ORF entries (RFC 5291), kept raw.
    pub data: Vec<u8>,
}

impl BgpRouteRefreshMessage {
    /// The AFI as a typed [Afi], if it is a known address family.
    pub fn afi(&self) -> Option<Afi> {
        Afi::try_from(self.afi).ok()
    }

    /// The SAFI as a typed [Safi], if it is a known subsequent address family.
    pub fn safi(&self) -> Option<Safi> {
        Safi::try_from(self.safi).ok()
    }

    /// Decode the ORF data carried in the trailing bytes of this
    /// ROUTE-REFRESH message (RFC 5291 §4, RFC 5292 §3).
    ///
    /// Returns `Ok(None)` when the message carries no trailing ORF data. ORF
    /// blocks of the modeled Address Prefix ORF type (64) have their entries
    /// decoded; other ORF types keep their entry bytes in
    /// [`RouteRefreshOrfBlock::raw_entries`].
    pub fn orfs(&self) -> Result<Option<RouteRefreshOrf>, crate::error::ParserError> {
        if self.subtype != 0 {
            return Ok(None);
        }
        crate::models::bgp::orf::parse_route_refresh_orfs(&self.data, self.afi)
    }

    /// RFC 7313 Section 5 validation findings for this message.
    ///
    /// A subtype other than 0-2 MUST be ignored (and SHOULD be logged) by a
    /// live speaker, and a BoRR/EoRR message (subtype 1 or 2) whose body is
    /// not exactly 4 bytes is an "Invalid Message Length" error. Both rules
    /// only apply when the Enhanced Route Refresh capability was negotiated,
    /// which MRT data cannot show, so the parser reports them as warnings
    /// while retaining the message.
    pub fn validation_warnings(&self) -> Vec<crate::error::BgpValidationWarning> {
        use crate::error::BgpValidationWarning;
        let mut warnings = Vec::new();
        match self.subtype {
            0 => {}
            1 | 2 => {
                if !self.data.is_empty() {
                    warnings.push(BgpValidationWarning::InvalidRouteRefreshLength {
                        subtype: self.subtype,
                        length: 4 + self.data.len(),
                    });
                }
            }
            subtype => {
                warnings.push(BgpValidationWarning::UnknownRouteRefreshSubtype { subtype });
            }
        }
        // RFC 5292 §2: the Address Prefix ORF Maxlen must not exceed the host
        // address length of the address family.
        if self.subtype == 0 {
            match self.orfs() {
                Ok(Some(orfs)) => {
                    let max_bits: Option<usize> = match self.afi {
                        1 => Some(32),
                        2 => Some(128),
                        _ => None,
                    };
                    if let Some(max_bits) = max_bits {
                        for block in &orfs.orf_blocks {
                            for entry in &block.entries {
                                if let RouteRefreshOrfValue::AddressPrefix {
                                    min_len,
                                    max_len,
                                    ..
                                } = &entry.value
                                {
                                    // Maxlen is bounded by the host length; a Minlen
                                    // above it with Maxlen unspecified is equally
                                    // impossible to match.
                                    let offending = if *max_len != 0 {
                                        Some(*max_len)
                                    } else if *min_len != 0 {
                                        Some(*min_len)
                                    } else {
                                        None
                                    };
                                    if let Some(len) = offending {
                                        if usize::from(len) > max_bits {
                                            warnings.push(
                                            BgpValidationWarning::RouteRefreshOrfInvalidMaxLen {
                                                orf_type: block.orf_type,
                                                max_len: len,
                                                max_afi_len: max_bits as u8,
                                            },
                                        );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Ok(None) => {}
                // An unmodeled AFI for the Address Prefix ORF is not malformed
                // ORF data.
                Err(crate::error::ParserError::Unsupported(_)) => {}
                Err(error) => {
                    warnings.push(BgpValidationWarning::RouteRefreshOrfMalformed {
                        reason: error.to_string(),
                    });
                }
            }
        }
        warnings
    }

    /// Build the NOTIFICATION a conformant receiver sends for an invalid-length
    /// BoRR/EoRR ROUTE-REFRESH message (RFC 7313 §5): error code 7 (ROUTE-REFRESH
    /// Message Error), subcode 1 (Invalid Message Length), with the complete
    /// 19-octet-header ROUTE-REFRESH message in the Data field.
    ///
    /// Returns `None` for a valid-length message or a subtype other than 1 or 2.
    pub fn invalid_length_notification(&self) -> Option<BgpNotificationMessage> {
        if !matches!(self.subtype, 1 | 2) || self.data.is_empty() {
            return None;
        }
        let length = 19 + 4 + self.data.len();
        let mut data = Vec::with_capacity(length);
        data.extend_from_slice(&[0xFF; 16]);
        data.extend_from_slice(&(length as u16).to_be_bytes());
        data.push(BgpMessageType::ROUTE_REFRESH as u8);
        data.extend_from_slice(&self.afi.to_be_bytes());
        data.push(self.subtype);
        data.push(self.safi);
        data.extend_from_slice(&self.data);
        Some(BgpNotificationMessage {
            error: BgpError::RouteFreshError(RouteRefreshError::INVALID_MESSAGE_LENGTH),
            data,
        })
    }
}

/// BGP Open Message
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
///  +-+-+-+-+-+-+-+-+
///  |    Version    |
///  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///  |     My Autonomous System      |
///  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///  |           Hold Time           |
///  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///  |                         BGP Identifier                        |
///  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///  | Opt Parm Len  |
///  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///  |                                                               |
///  |             Optional Parameters (variable)                    |
///  |                                                               |
///  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BgpOpenMessage {
    pub version: u8,
    pub asn: Asn,
    pub hold_time: u16,
    pub bgp_identifier: BgpIdentifier,
    pub extended_length: bool,
    pub opt_params: Vec<OptParam>,
}

impl BgpOpenMessage {
    /// Validation findings for this OPEN message (RFC 4271 §4.2 / §6.2,
    /// RFC 7607 Section 2, RFC 7911 Section 4, RFC 9234 Section 4, RFC 6286
    /// §2.2).
    ///
    /// RFC 4271 §4.2 / §6.2: the Version field must be 4 (Unsupported Version
    /// Number), and the BGP Identifier must not be zero (Bad BGP Identifier;
    /// RFC 6286 §2.2 relaxes the identifier to any non-zero 4-octet value).
    /// RFC 7607 Section 2: receiving AS 0 as the 2-octet My AS field is an
    /// OPEN Message Error / Bad Peer AS for a conformant speaker. Hold Time
    /// values 1 and 2 are rejected as Unacceptable Hold Time (RFC 4271
    /// §4.2 / §6.2, RFC 4271bis §5.2 / §8.3). RFC 7911
    /// Section 4: multiple AFI/SAFI pairs MUST be carried as multiple tuples
    /// inside a single ADD-PATH capability (code 69), not as multiple
    /// capability instances; instances are counted across every Capabilities
    /// optional parameter (RFC 5492 Section 4). RFC 9234: a sender MUST NOT
    /// advertise multiple BGP Role capabilities (code 9); duplicates with the
    /// same value are treated as a single capability, while differing values
    /// are a Role Mismatch Notification (code 2, subcode 11). MRT data carries
    /// no session context, so the parser retains the parsed message and
    /// reports the findings as warnings.
    pub fn validation_warnings(&self) -> Vec<crate::error::BgpValidationWarning> {
        use crate::error::BgpValidationWarning;
        let mut warnings = Vec::new();
        if self.version != 4 {
            warnings.push(BgpValidationWarning::OpenUnsupportedVersion {
                version: self.version,
            });
        }
        if self.bgp_identifier.is_unspecified() {
            warnings.push(BgpValidationWarning::OpenBgpIdentifierZero);
        }
        let mut peer_as_zero = self.asn.to_u32() == 0;
        for param in &self.opt_params {
            let ParamValue::Capacities(capabilities) = &param.param_value else {
                continue;
            };
            for capability in capabilities {
                if capability.ty == BgpCapabilityType::SUPPORT_FOR_4_OCTET_AS_NUMBER_CAPABILITY {
                    if let CapabilityValue::FourOctetAs(cap) = &capability.value {
                        if cap.asn == 0 {
                            peer_as_zero = true;
                        }
                    }
                }
            }
        }
        if peer_as_zero {
            warnings.push(BgpValidationWarning::OpenMyAsZero);
        }
        if self.hold_time == 1 || self.hold_time == 2 {
            warnings.push(BgpValidationWarning::OpenHoldTimeUnacceptable {
                hold_time: self.hold_time,
            });
        }
        let capability_count = self
            .opt_params
            .iter()
            .filter_map(|param| match &param.param_value {
                ParamValue::Capacities(capabilities) => Some(capabilities.as_slice()),
                ParamValue::Raw(_) => None,
            })
            .flatten()
            .filter(|capability| capability.ty == BgpCapabilityType::ADD_PATH_CAPABILITY)
            .count();
        if capability_count > 1 {
            warnings.push(BgpValidationWarning::MultipleAddPathCapabilities { capability_count });
        }
        let mut roles: Vec<u8> = Vec::new();
        for param in &self.opt_params {
            if param.param_type != 2 {
                continue;
            }
            let ParamValue::Capacities(capabilities) = &param.param_value else {
                continue;
            };
            for capability in capabilities {
                if capability.ty != BgpCapabilityType::BGP_ROLE {
                    continue;
                }
                match &capability.value {
                    CapabilityValue::BgpRole(role) => roles.push(role.role as u8),
                    // A code-9 capability whose value failed typed parsing is kept
                    // raw; a one-octet value (e.g. unassigned role 5-255) still
                    // carries a Role value for duplicate detection.
                    CapabilityValue::Raw(bytes) if bytes.len() == 1 => roles.push(bytes[0]),
                    _ => {}
                }
            }
        }
        if let Some(&first) = roles.first() {
            if roles.iter().all(|&role| role == first) {
                if roles.len() > 1 {
                    warnings.push(BgpValidationWarning::DuplicateRoleCapability { role: first });
                }
            } else {
                warnings.push(BgpValidationWarning::ConflictingRoleCapabilities { roles });
            }
        }

        // RFC 4271bis §8.3 / RFC 4271 §6.2: an optional parameter type other
        // than Capabilities (2) is an unrecognized parameter. RFC 9072's
        // extended-length marker (255) is consumed before this list only in
        // the first position, so a later type-255 parameter lands here too.
        let mut capabilities_parameter_count = 0usize;
        let mut capability_instances: Vec<(u8, &Capability)> = Vec::new();
        for param in &self.opt_params {
            if param.param_type != 2 {
                warnings.push(BgpValidationWarning::UnsupportedOptionalParameter {
                    parameter_type: param.param_type,
                });
                continue;
            }
            capabilities_parameter_count += 1;
            if let ParamValue::Capacities(capabilities) = &param.param_value {
                for capability in capabilities {
                    capability_instances.push((capability.ty.into(), capability));
                }
            }
        }
        // RFC 4271bis §5.2.2.1: the Capabilities Optional Parameter MUST occur
        // only once; receivers must accept multiple instances.
        if capabilities_parameter_count > 1 {
            warnings.push(BgpValidationWarning::MultipleCapabilitiesParameters {
                parameter_count: capabilities_parameter_count,
            });
        }

        // RFC 4271 §6.2 / RFC 4271bis §8.3: a recognized capability whose value
        // failed typed decoding is retained raw and reported as malformed.
        // Values the model does not support (for example an unmodeled AFI/SAFI)
        // are not malformed and are not reported.
        for (code, capability) in &capability_instances {
            if let CapabilityValue::Raw(data) = &capability.value {
                if matches!(*code, 1 | 2 | 5 | 6 | 7 | 9 | 64 | 65 | 69 | 70 | 71)
                    && capabilities::capability_raw_is_malformed(*code, data)
                {
                    warnings.push(BgpValidationWarning::MalformedCapabilityValue {
                        capability_code: *code,
                    });
                }
            }
        }

        // RFC 4724 §3: at most one Graceful Restart capability (code 64).
        let graceful_restart_count = capability_instances
            .iter()
            .filter(|(code, _)| *code == u8::from(BgpCapabilityType::GRACEFUL_RESTART_CAPABILITY))
            .count();
        if graceful_restart_count > 1 {
            warnings.push(BgpValidationWarning::MultipleGracefulRestartCapabilities {
                capability_count: graceful_restart_count,
            });
        }

        // RFC 9494 §3.1 / §4.1 / §4.5: an LLGR capability (code 71) without a
        // Graceful Restart capability (code 64) MUST be disregarded.
        let llgr_count = capability_instances
            .iter()
            .filter(|(code, _)| {
                *code == u8::from(BgpCapabilityType::LONG_LIVED_GRACEFUL_RESTART_CAPABILITY)
            })
            .count();
        if llgr_count > 0 && graceful_restart_count == 0 {
            warnings.push(BgpValidationWarning::LlgrWithoutGracefulRestart);
        }

        // RFC 4271bis §5.2.2.1: identical capability instances (same code,
        // length and value) SHOULD NOT be repeated. Codes 9, 64 and 69 have
        // dedicated duplicate rules above and below.
        let mut duplicate_reported: Vec<u8> = Vec::new();
        for (index, (code, capability)) in capability_instances.iter().enumerate() {
            if matches!(*code, 9 | 64 | 69) || duplicate_reported.contains(code) {
                continue;
            }
            let repeated = capability_instances[..index]
                .iter()
                .any(|(other_code, other)| other_code == code && other.value == capability.value);
            if repeated {
                duplicate_reported.push(*code);
                warnings.push(BgpValidationWarning::DuplicateCapability {
                    capability_code: *code,
                });
            }
        }
        warnings
    }

    /// Effective peer AS number per RFC 6793 §4.1: the AS number in the
    /// 4-octet AS capability (code 65) value when present, otherwise the
    /// 2-octet My AS field of the OPEN message.
    pub fn effective_asn(&self) -> Asn {
        for param in &self.opt_params {
            if let ParamValue::Capacities(capabilities) = &param.param_value {
                for capability in capabilities {
                    if let CapabilityValue::FourOctetAs(capability) = &capability.value {
                        return Asn::new_32bit(capability.asn);
                    }
                }
            }
        }
        self.asn
    }

    /// Iterate over the capability instances carried by this OPEN message.
    pub fn capabilities(&self) -> impl Iterator<Item = &Capability> {
        self.opt_params
            .iter()
            .filter_map(|param| match &param.param_value {
                ParamValue::Capacities(capabilities) => Some(capabilities.iter()),
                ParamValue::Raw(_) => None,
            })
            .flatten()
    }

    /// The Long-Lived Graceful Restart capability when it is in effect.
    ///
    /// RFC 9494 §3.1, §4.1 and §4.5: an LLGR capability (code 71) received
    /// without an accompanying Graceful Restart capability (code 64) MUST be
    /// disregarded, as though it had not been received. Returns the first
    /// decoded LLGR capability only when a code 64 capability is present.
    pub fn long_lived_graceful_restart_capability(
        &self,
    ) -> Option<&LongLivedGracefulRestartCapability> {
        let has_graceful_restart = self
            .capabilities()
            .any(|cap| cap.ty == BgpCapabilityType::GRACEFUL_RESTART_CAPABILITY);
        if !has_graceful_restart {
            return None;
        }
        self.capabilities().find_map(|cap| match &cap.value {
            CapabilityValue::LongLivedGracefulRestart(llgr) => Some(llgr),
            _ => None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct OptParam {
    pub param_type: u8,
    pub param_value: ParamValue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ParamValue {
    Raw(Vec<u8>),
    Capacities(Vec<Capability>),
}

/// BGP Capability.
///
/// - RFC3392: <https://datatracker.ietf.org/doc/html/rfc3392>
/// - Capability codes: <https://www.iana.org/assignments/capability-codes/capability-codes.xhtml#capability-codes-2>
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Capability {
    pub ty: BgpCapabilityType,
    pub value: CapabilityValue,
}

/// Parsed BGP capability values
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum CapabilityValue {
    /// Raw unparsed capability data
    Raw(Vec<u8>),
    /// Multiprotocol Extensions capability - RFC 2858, Section 7
    MultiprotocolExtensions(MultiprotocolExtensionsCapability),
    /// Route Refresh capability - RFC 2918
    RouteRefresh(RouteRefreshCapability),
    /// Enhanced Route Refresh capability - RFC 7313
    EnhancedRouteRefresh(EnhancedRouteRefreshCapability),
    /// Extended Next Hop capability - RFC 8950, Section 3
    ExtendedNextHop(ExtendedNextHopCapability),
    /// Graceful Restart capability - RFC 4724
    GracefulRestart(GracefulRestartCapability),
    /// 4-octet AS number capability - RFC 6793
    FourOctetAs(FourOctetAsCapability),
    /// ADD-PATH capability - RFC 7911
    AddPath(AddPathCapability),
    /// BGP Role capability - RFC 9234
    BgpRole(BgpRoleCapability),
    /// BGP Extended Message capability - RFC 8654
    BgpExtendedMessage(BgpExtendedMessageCapability),
    /// BGPsec capability - RFC 8205 §2.1
    Bgpsec(BgpsecCapability),
    /// Long-Lived Graceful Restart capability - RFC 9494
    LongLivedGracefulRestart(LongLivedGracefulRestartCapability),
}

#[derive(Debug, Clone, PartialEq, Default, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
/// BGP Update Message.
///
/// Corresponding RFC section: <https://datatracker.ietf.org/doc/html/rfc4271#section-4.3>
pub struct BgpUpdateMessage {
    /// Withdrawn prefixes in this update message.
    ///
    /// **IMPORTANT:** Do **not** access this field directly in order to get all withdrawn prefixes.
    /// Some withdrawn prefixes may be present in the [`AttributeValue::MpUnreachNlri`] attribute,
    /// and will **not** be included here. Accessing this field directly may cause you to miss
    /// IPv6 or multi-protocol prefixes.
    ///
    /// Instead, use [`Elementor::bgp_update_to_elems`](crate::Elementor::bgp_update_to_elems) to reliably extract all withdrawn prefixes from the update,
    /// or combine this field with prefixes found in the `MpUnreachNlri` attribute manually.
    ///
    /// Note that the element projection applies RFC 4271 §4.3: a withdrawn prefix that the
    /// same UPDATE also announces does not count as withdrawn and is omitted from the
    /// elements, while this field keeps both lists exactly as sent.
    ///
    /// See
    /// * RFC4271 Section 4.3: <https://datatracker.ietf.org/doc/html/rfc4271#section-4.3>
    /// * RFC4760 Section 4: <https://datatracker.ietf.org/doc/html/rfc4760#section-4>
    pub withdrawn_prefixes: Vec<NetworkPrefix>,

    /// BGP path attributes.
    pub attributes: Attributes,

    /// Network prefixes that are being advertised in this update message.
    ///
    /// **IMPORTANT:** Do **not** access this field directly in order to get all announced prefixes.
    /// Some advertised prefixes may be present in the [`AttributeValue::MpReachNlri`] attribute,
    /// and will **not** be included here. Accessing this field directly may cause you to miss
    /// IPv6 or multi-protocol prefixes.
    ///
    /// Instead, use [`Elementor::bgp_update_to_elems`](crate::Elementor::bgp_update_to_elems) to reliably extract all announced prefixes from the update,
    /// or combine this field with prefixes found in the `MpReachNlri` attribute manually.
    ///
    /// The element projection applies RFC 4271 §4.3 as well: a prefix the same UPDATE
    /// withdraws and announces is reported as an announcement only, while this field keeps
    /// both lists exactly as sent.
    ///
    /// See
    ///
    /// * RFC4271 Section 4.3: <https://datatracker.ietf.org/doc/html/rfc4271#section-4.3>
    /// * RFC4760 Section 3: <https://datatracker.ietf.org/doc/html/rfc4760#section-3>
    pub announced_prefixes: Vec<NetworkPrefix>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BgpNotificationMessage {
    pub error: BgpError,
    pub data: Vec<u8>,
}

impl BgpNotificationMessage {
    /// Decode the Data field of an Unsupported Capability NOTIFICATION (OPEN
    /// Message Error code 2, subcode 7) as the list of Capability TLVs that
    /// caused the notification (RFC 5492 §3, §5).
    ///
    /// Returns `Ok(None)` when this NOTIFICATION carries another error
    /// code/subcode, and `Err` when the Data field is not a well-formed
    /// capability list.
    #[cfg(feature = "parser")]
    pub fn unsupported_capabilities(
        &self,
    ) -> Result<Option<Vec<Capability>>, crate::error::ParserError> {
        if self.error.get_codes() != (2, 7) {
            return Ok(None);
        }
        let mut data = bytes::Bytes::from(self.data.clone());
        let capabilities = crate::parser::bgp::messages::parse_capability_tlvs(&mut data)?;
        if !data.is_empty() {
            return Err(crate::error::ParserError::ParseError(format!(
                "NOTIFICATION capability data has {} trailing byte(s)",
                data.len()
            )));
        }
        Ok(Some(capabilities))
    }

    /// Decode the RFC 9003 Shutdown Communication carried by a Cease
    /// Administrative Shutdown (subcode 2) or Administrative Reset (subcode 4)
    /// NOTIFICATION.
    ///
    /// Returns `None` when the NOTIFICATION is not one of those Cease subcodes
    /// or carries no Data field. The Data field starts with the 8-bit Length
    /// octet followed by the Shutdown Communication bytes; a declared length
    /// longer than the bytes present is clamped so the raw payload stays
    /// inspectable, and `validation_warnings()` reports the framing finding.
    pub fn shutdown_communication(&self) -> Option<ShutdownCommunication> {
        let (code, subcode) = self.error.get_codes();
        if code != 6 || !matches!(subcode, 2 | 4) || self.data.is_empty() {
            return None;
        }
        let declared = self.data[0] as usize;
        let available = &self.data[1..];
        let payload = &available[..declared.min(available.len())];
        let text = std::str::from_utf8(payload).ok().map(str::to_string);
        Some(ShutdownCommunication {
            text,
            raw: payload.to_vec(),
        })
    }

    /// Decode the BGP NOTIFICATION encapsulated in a Cease Hard Reset
    /// NOTIFICATION (RFC 8538 §5.2) as an inner `BgpNotificationMessage`.
    ///
    /// The Hard Reset Data field is the inner Error Code, Error Subcode and
    /// remaining Data (RFC 8538 §3). Returns `None` when this is not a Cease
    /// Hard Reset (subcode 9) with at least an inner code and subcode octet.
    pub fn encapsulated_notification(&self) -> Option<BgpNotificationMessage> {
        let (code, subcode) = self.error.get_codes();
        if code != 6 || subcode != 9 || self.data.len() < 2 {
            return None;
        }
        Some(BgpNotificationMessage {
            error: BgpError::new(self.data[0], self.data[1]),
            data: self.data[2..].to_vec(),
        })
    }

    /// Decode the optional Address Family and Prefix Upper Bound carried in the
    /// Data field of a Cease Maximum Number of Prefixes Reached NOTIFICATION
    /// (subcode 1, RFC 4486 §4).
    ///
    /// Returns `None` when the error is not Cease subcode 1 or the Data field
    /// is not the optional 7-octet `<AFI, SAFI, Prefix upper bound>` encoding.
    pub fn max_prefixes_reached(&self) -> Option<MaxPrefixesReached> {
        let (code, subcode) = self.error.get_codes();
        if code != 6 || subcode != 1 || self.data.len() != 7 {
            return None;
        }
        Some(MaxPrefixesReached {
            afi: u16::from_be_bytes([self.data[0], self.data[1]]),
            safi: self.data[2],
            prefix_upper_bound: u32::from_be_bytes([
                self.data[3],
                self.data[4],
                self.data[5],
                self.data[6],
            ]),
        })
    }

    /// Decode the unexpected message type carried in the 1-octet Data field of
    /// a Finite State Machine Error NOTIFICATION subcodes 1-3 (RFC 6608 §4).
    ///
    /// Returns `None` when the error is not such a NOTIFICATION, the Data field
    /// is not exactly 1 octet, or the octet is not a known BGP message type.
    pub fn unexpected_message_type(&self) -> Option<BgpMessageType> {
        let (code, subcode) = self.error.get_codes();
        if code != 5 || !matches!(subcode, 1..=3) || self.data.len() != 1 {
            return None;
        }
        BgpMessageType::try_from(self.data[0]).ok()
    }

    /// Validation findings for this NOTIFICATION message: RFC 9003 Shutdown
    /// Communication framing/encoding and RFC 6608 unexpected message Data
    /// length.
    pub fn validation_warnings(&self) -> Vec<crate::error::BgpValidationWarning> {
        self.validation_warnings_nested(0)
    }

    fn validation_warnings_nested(&self, depth: u8) -> Vec<crate::error::BgpValidationWarning> {
        use crate::error::BgpValidationWarning;
        let mut warnings = Vec::new();
        let (code, subcode) = self.error.get_codes();
        if code == 5 && matches!(subcode, 1..=3) && self.data.len() != 1 {
            warnings.push(BgpValidationWarning::UnexpectedMessageTypeDataLength {
                subcode,
                length: self.data.len(),
            });
        }
        if code != 6 {
            return warnings;
        }
        match subcode {
            // RFC 9003: Administrative Shutdown / Administrative Reset may carry
            // a Length octet followed by the UTF-8 Shutdown Communication.
            2 | 4 => {
                if let Some(&length_octet) = self.data.first() {
                    let declared = length_octet as usize;
                    let actual = self.data.len() - 1;
                    if declared != actual {
                        warnings.push(BgpValidationWarning::ShutdownCommunicationMalformedLength {
                            declared: length_octet,
                            actual,
                        });
                    }
                    let payload = &self.data[1..1 + declared.min(actual)];
                    if let Err(error) = std::str::from_utf8(payload) {
                        warnings.push(BgpValidationWarning::ShutdownCommunicationInvalidUtf8 {
                            reason: error.to_string(),
                        });
                    }
                }
            }
            // Subcode 1 carries the RFC 4486 prefix-limit data.
            1 => {}
            // Subcode 9 carries the RFC 8538 encapsulated NOTIFICATION; validate
            // it with the same rules, bounded so nested headers cannot recurse
            // without limit.
            9 => {
                if depth < 3 {
                    if let Some(inner) = self.encapsulated_notification() {
                        warnings.extend(inner.validation_warnings_nested(depth + 1));
                    }
                }
            }
            _ if !self.data.is_empty() => {
                warnings
                    .push(BgpValidationWarning::InvalidShutdownCommunicationSubcode { subcode });
            }
            _ => {}
        }
        warnings
    }
}

/// Shutdown Communication decoded from a Cease NOTIFICATION (RFC 9003).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ShutdownCommunication {
    /// UTF-8 text when the payload is valid UTF-8; `None` for invalid UTF-8.
    pub text: Option<String>,
    /// Raw Shutdown Communication payload bytes as carried.
    pub raw: Vec<u8>,
}

/// Optional Data field of a Cease Maximum Number of Prefixes Reached
/// NOTIFICATION (RFC 4486 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MaxPrefixesReached {
    /// Address Family Identifier
    pub afi: u16,
    /// Subsequent Address Family Identifier
    pub safi: u8,
    /// Prefix upper bound
    pub prefix_upper_bound: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::BgpValidationWarning;

    fn route_refresh(subtype: u8, data: Vec<u8>) -> BgpRouteRefreshMessage {
        BgpRouteRefreshMessage {
            afi: 1,
            subtype,
            safi: 1,
            data,
        }
    }

    #[test]
    fn test_route_refresh_validation_warnings() {
        // Normal refreshes without ORF data carry no findings
        assert!(route_refresh(0, vec![]).validation_warnings().is_empty());
        // ORF data with only a When-to-refresh octet and no ORF block is malformed
        assert!(matches!(
            route_refresh(0, vec![0x01])
                .validation_warnings()
                .as_slice(),
            [BgpValidationWarning::RouteRefreshOrfMalformed { .. }]
        ));

        // BoRR/EoRR with an exactly 4-byte body are clean
        assert!(route_refresh(1, vec![]).validation_warnings().is_empty());
        assert!(route_refresh(2, vec![]).validation_warnings().is_empty());

        // BoRR/EoRR with trailing bytes violate the RFC 7313 length rule
        assert_eq!(
            route_refresh(2, vec![0xDE, 0xAD, 0xBE]).validation_warnings(),
            vec![BgpValidationWarning::InvalidRouteRefreshLength {
                subtype: 2,
                length: 7
            }]
        );

        // Subtypes outside 0-2 are unknown
        assert_eq!(
            route_refresh(3, vec![]).validation_warnings(),
            vec![BgpValidationWarning::UnknownRouteRefreshSubtype { subtype: 3 }]
        );
    }

    #[test]
    fn test_message_type() {
        let open = BgpMessage::Open(BgpOpenMessage {
            version: 4,
            asn: Asn::new_32bit(1),
            hold_time: 180,
            bgp_identifier: Ipv4Addr::new(192, 0, 2, 1),
            extended_length: false,
            opt_params: vec![],
        });
        assert_eq!(open.msg_type(), BgpMessageType::OPEN);

        let update = BgpMessage::Update(BgpUpdateMessage::default());
        assert_eq!(update.msg_type(), BgpMessageType::UPDATE);

        let notification = BgpMessage::Notification(BgpNotificationMessage {
            error: BgpError::Unknown(0, 0),
            data: vec![],
        });
        assert_eq!(notification.msg_type(), BgpMessageType::NOTIFICATION);

        let keepalive = BgpMessage::KeepAlive;
        assert_eq!(keepalive.msg_type(), BgpMessageType::KEEPALIVE);
    }

    #[test]
    #[cfg(feature = "serde")]
    fn test_serde() {
        let open = BgpMessage::Open(BgpOpenMessage {
            version: 4,
            asn: Asn::new_32bit(1),
            hold_time: 180,
            bgp_identifier: Ipv4Addr::new(192, 0, 2, 1),
            extended_length: false,
            opt_params: vec![],
        });
        let serialized = serde_json::to_string(&open).unwrap();
        let deserialized: BgpMessage = serde_json::from_str(&serialized).unwrap();
        assert_eq!(open, deserialized);

        let update = BgpMessage::Update(BgpUpdateMessage::default());
        let serialized = serde_json::to_string(&update).unwrap();
        let deserialized: BgpMessage = serde_json::from_str(&serialized).unwrap();
        assert_eq!(update, deserialized);

        let notification = BgpMessage::Notification(BgpNotificationMessage {
            error: BgpError::Unknown(0, 0),
            data: vec![],
        });
        let serialized = serde_json::to_string(&notification).unwrap();
        let deserialized: BgpMessage = serde_json::from_str(&serialized).unwrap();
        assert_eq!(notification, deserialized);

        let keepalive = BgpMessage::KeepAlive;
        let serialized = serde_json::to_string(&keepalive).unwrap();
        let deserialized: BgpMessage = serde_json::from_str(&serialized).unwrap();
        assert_eq!(keepalive, deserialized);
    }
}
