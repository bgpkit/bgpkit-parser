/*!
error module defines the error types used in bgpkit-parser.
*/
use crate::models::{Afi, AttrType, Bgp4MpType, BgpState, EntryType, Safi, TableDumpV2Type};
use num_enum::TryFromPrimitiveError;
#[cfg(feature = "oneio")]
use oneio::OneIoError;
use std::fmt::{Display, Formatter};
use std::io::ErrorKind;
use std::{error::Error, fmt, io};

#[derive(Debug)]
#[non_exhaustive]
pub enum ParserError {
    IoError(io::Error),
    EofError(io::Error),
    #[cfg(feature = "oneio")]
    OneIoError(OneIoError),
    EofExpected,
    ParseError(String),
    TruncatedMsg(String),
    Unsupported(String),
    /// An MRT common header declared a body over the 16 MiB limit. The length is
    /// untrusted, so the reader is left past the header with no record boundary to
    /// resume from, and the iterators stop instead of reading the body as headers.
    OversizedRecord {
        /// The declared body length that exceeded the limit.
        length: u32,
    },
    FilterError(String),
    /// NLRI length field is inconsistent with content
    /// (total_bits < minimum required, or underflow in prefix calculation)
    InvalidLabeledNlriLength,
    /// Input ended before completing NLRI structure
    TruncatedLabeledNlri,
    /// Input ended in the middle of prefix data
    TruncatedPrefix,
    /// Exceeded configured max_labels without finding Bottom-of-Stack bit
    MaxLabelStackDepthExceeded,
    /// Invalid prefix in NLRI
    InvalidPrefix,
    /// The MP_REACH_NLRI Length of Next Hop Address field is not a defined
    /// next-hop encoding, so the NLRI after it cannot be located
    /// (RFC 4271bis §8.4.5.1).
    MpReachNextHopLengthMismatch {
        afi: Afi,
        safi: Safi,
        next_hop_length: usize,
    },
    /// A Flow-Spec NLRI entry could not be decoded as RFC 8955 / RFC 8956
    /// requires (unknown component type, component ordering, invalid prefix
    /// offset or length, or a MUST-level component encoding).
    MalformedFlowSpecNlri {
        afi: Afi,
        safi: Safi,
        reason: String,
    },
    /// A BGPsec_PATH attribute value is not syntactically valid: its
    /// Secure_Path Length or a Signature_Block Length is inconsistent with the
    /// attribute value, the Secure_Path carries no segment, or the
    /// Signature_Block sequence is empty or longer than two blocks (RFC 8205
    /// §3, §3.1, §3.2). The attribute stays raw.
    MalformedBgpsecPath {
        reason: String,
    },
}

impl Error for ParserError {}

/// Errors that can occur when encoding BGP/MRT messages to wire format.
///
/// These arise when in-memory data structures contain values that cannot be
/// represented in their wire-format fields (e.g. an AS_PATH segment with more
/// than 255 ASes, or an attribute value exceeding 65535 bytes). All such
/// conditions were previously handled by silently truncating — see issue #313.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodingError {
    /// A value exceeded the maximum size that fits in its wire-format field.
    ///
    /// `field` names the wire field (e.g. `"AS_PATH segment count"`,
    /// `"BGP attribute value length"`). `actual` is the byte/element count
    /// that overflowed; `max` is the field's capacity.
    ValueTooLarge {
        field: &'static str,
        actual: usize,
        max: usize,
    },
    /// The value cannot be represented in wire format at all (e.g. ATTR_SET
    /// encoding is not implemented, a labeled NLRI has an empty label stack,
    /// or a BGP OPEN optional parameter uses the reserved type 255).
    Unencodable { field: &'static str, reason: String },
}

impl EncodingError {
    pub(crate) fn too_large(field: &'static str, actual: usize, max: usize) -> Self {
        EncodingError::ValueTooLarge { field, actual, max }
    }

    #[cfg(feature = "parser")]
    pub(crate) fn unencodable(field: &'static str, reason: impl Into<String>) -> Self {
        EncodingError::Unencodable {
            field,
            reason: reason.into(),
        }
    }
}

/// Check that `actual` fits within `max`, returning `actual` unchanged.
///
/// This is the single place where wire-format capacity checks happen, so
/// non-power-of-two bounds (e.g. the 12-bit FlowSpec NLRI length) are an
/// explicit, greppable decision at the call site.
pub(crate) fn check_max(
    field: &'static str,
    actual: usize,
    max: usize,
) -> Result<usize, EncodingError> {
    if actual > max {
        return Err(EncodingError::too_large(field, actual, max));
    }
    Ok(actual)
}

impl Display for EncodingError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            EncodingError::ValueTooLarge { field, actual, max } => write!(
                f,
                "encoding error: {field} ({actual}) exceeds maximum ({max})"
            ),
            EncodingError::Unencodable { field, reason } => {
                write!(f, "encoding error: {field} cannot be encoded: {reason}")
            }
        }
    }
}

impl Error for EncodingError {}

#[derive(Debug)]
pub struct ParserErrorWithBytes {
    pub error: ParserError,
    pub bytes: Option<Vec<u8>>,
}

impl Display for ParserErrorWithBytes {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.error)
    }
}

impl Error for ParserErrorWithBytes {}

/// implement Display trait for Error which satistifies the std::error::Error
/// trait's requirement (must implement Display and Debug traits, Debug already derived)
impl Display for ParserError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            ParserError::IoError(e) => write!(f, "Error: {e}"),
            ParserError::EofError(e) => write!(f, "Error: {e}"),
            ParserError::ParseError(s) => write!(f, "Error: {s}"),
            ParserError::TruncatedMsg(s) => write!(f, "Error: {s}"),
            ParserError::Unsupported(s) => write!(f, "Error: {s}"),
            ParserError::OversizedRecord { length } => {
                write!(f, "Error: MRT message too large: {length} bytes")
            }
            ParserError::EofExpected => write!(f, "Error: reach end of file"),
            #[cfg(feature = "oneio")]
            ParserError::OneIoError(e) => write!(f, "Error: {e}"),
            ParserError::FilterError(e) => write!(f, "Error: {e}"),
            ParserError::InvalidLabeledNlriLength => {
                write!(f, "Error: invalid labeled NLRI length field")
            }
            ParserError::TruncatedLabeledNlri => write!(f, "Error: truncated labeled NLRI"),
            ParserError::TruncatedPrefix => write!(f, "Error: truncated prefix in NLRI"),
            ParserError::MaxLabelStackDepthExceeded => write!(
                f,
                "Error: max label stack depth exceeded without finding BoS bit"
            ),
            ParserError::InvalidPrefix => write!(f, "Error: invalid prefix in NLRI"),
            ParserError::MpReachNextHopLengthMismatch {
                afi,
                safi,
                next_hop_length,
            } => write!(
                f,
                "Error: MP_REACH_NLRI next hop length {next_hop_length} is inconsistent with AFI {afi:?}/SAFI {safi:?}"
            ),
            ParserError::MalformedFlowSpecNlri { afi, safi, reason } => write!(
                f,
                "Error: malformed Flow-Spec NLRI for AFI {afi:?}/SAFI {safi:?}: {reason}"
            ),
            ParserError::MalformedBgpsecPath { reason } => {
                write!(f, "Error: malformed BGPsec_PATH attribute: {reason}")
            }
        }
    }
}

#[cfg(feature = "oneio")]
impl From<OneIoError> for ParserErrorWithBytes {
    fn from(error: OneIoError) -> Self {
        ParserErrorWithBytes {
            error: ParserError::OneIoError(error),
            bytes: None,
        }
    }
}

#[cfg(feature = "oneio")]
impl From<OneIoError> for ParserError {
    fn from(error: OneIoError) -> Self {
        ParserError::OneIoError(error)
    }
}

impl From<ParserError> for ParserErrorWithBytes {
    fn from(error: ParserError) -> Self {
        ParserErrorWithBytes { error, bytes: None }
    }
}

impl From<io::Error> for ParserError {
    fn from(io_error: io::Error) -> Self {
        match io_error.kind() {
            ErrorKind::UnexpectedEof => ParserError::EofError(io_error),
            _ => ParserError::IoError(io_error),
        }
    }
}

impl From<TryFromPrimitiveError<Bgp4MpType>> for ParserError {
    fn from(value: TryFromPrimitiveError<Bgp4MpType>) -> Self {
        ParserError::ParseError(format!("cannot parse bgp4mp subtype: {}", value.number))
    }
}

impl From<TryFromPrimitiveError<BgpState>> for ParserError {
    fn from(value: TryFromPrimitiveError<BgpState>) -> Self {
        ParserError::ParseError(format!("cannot parse bgp4mp state: {}", value.number))
    }
}

impl From<TryFromPrimitiveError<TableDumpV2Type>> for ParserError {
    fn from(value: TryFromPrimitiveError<TableDumpV2Type>) -> Self {
        ParserError::ParseError(format!("cannot parse table dump v2 type: {}", value.number))
    }
}

impl From<TryFromPrimitiveError<EntryType>> for ParserError {
    fn from(value: TryFromPrimitiveError<EntryType>) -> Self {
        ParserError::ParseError(format!("cannot parse entry type: {}", value.number))
    }
}

impl From<TryFromPrimitiveError<Afi>> for ParserError {
    fn from(value: TryFromPrimitiveError<Afi>) -> Self {
        ParserError::ParseError(format!("Unknown AFI type: {}", value.number))
    }
}

impl From<TryFromPrimitiveError<Safi>> for ParserError {
    fn from(value: TryFromPrimitiveError<Safi>) -> Self {
        ParserError::ParseError(format!("Unknown SAFI type: {}", value.number))
    }
}

/// Conformant receiver error-handling action for a [`BgpValidationWarning`].
///
/// Reflects the action a conformant BGP-4 / RFC 7606 receiver takes upon
/// encountering the finding, ordered from most severe to least severe so
/// callers can aggregate per-UPDATE severity with [`Ord::min`].
///
/// The offline parser remains permissive and lossless regardless of the
/// action returned here: `action()` classifies the wire finding rather than
/// what the parser itself does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
pub enum ValidationAction {
    /// Fatal session reset via BGP NOTIFICATION (RFC 4271 §6.3, RFC 7606 §2).
    SessionReset,
    /// Disable the affected AFI/SAFI, or reset the session if unsupported (RFC 7606 §7.11).
    AfiSafiDisable,
    /// Withdraw all routes carried in the UPDATE (RFC 7606 §2).
    TreatAsWithdraw,
    /// Discard the malformed attribute and retain the routes (RFC 7606 §2).
    AttributeDiscard,
    /// Sender-side conformance finding or ignored condition; no receiver action.
    None,
}

impl Display for ValidationAction {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            ValidationAction::SessionReset => write!(f, "session_reset"),
            ValidationAction::AfiSafiDisable => write!(f, "afi_safi_disable"),
            ValidationAction::TreatAsWithdraw => write!(f, "treat_as_withdraw"),
            ValidationAction::AttributeDiscard => write!(f, "attribute_discard"),
            ValidationAction::None => write!(f, "none"),
        }
    }
}

/// BGP validation warnings for RFC 7606 / RFC 7607 / RFC 9774 / RFC 8950 error handling.
/// These represent non-fatal validation issues that don't prevent parsing.
///
/// This enum is `#[non_exhaustive]` so that new warning variants can be added
/// in minor releases without breaking exhaustive matches. Use
/// [`BgpValidationWarning::code`] for a stable machine-readable identifier and
/// [`BgpValidationWarning::action`] for the conformant receiver action.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "ts-rs", derive(ts_rs::TS), ts(export))]
#[non_exhaustive]
pub enum BgpValidationWarning {
    /// Attribute flags conflict with attribute type code (RFC 4271 Section 6.3)
    AttributeFlagsError {
        attr_type: AttrType,
        expected_flags: u8,
        actual_flags: u8,
    },
    /// Attribute length conflicts with expected length (RFC 4271 Section 6.3)
    AttributeLengthError {
        attr_type: AttrType,
        expected_length: Option<usize>,
        actual_length: usize,
    },
    /// Missing well-known mandatory attribute (RFC 4271 Section 6.3)
    MissingWellKnownAttribute { attr_type: AttrType },
    /// Unrecognized well-known attribute (RFC 4271 Section 6.3)
    UnrecognizedWellKnownAttribute { attr_type_code: u8 },
    /// Invalid origin attribute value (RFC 4271 Section 6.3)
    InvalidOriginAttribute { value: u8 },
    /// Invalid next hop attribute (RFC 4271 Section 6.3)
    InvalidNextHopAttribute { reason: String },
    /// Malformed AS_PATH attribute (RFC 4271 Section 6.3)
    MalformedAsPath { reason: String },
    /// Optional attribute error (RFC 4271 Section 6.3)
    OptionalAttributeError { attr_type: AttrType, reason: String },
    /// Attribute appears more than once (RFC 4271 Section 6.3)
    DuplicateAttribute { attr_type: AttrType },
    /// Invalid network field in NLRI (RFC 4271 Section 6.3)
    InvalidNetworkField { reason: String },
    /// Malformed attribute list (RFC 4271 Section 6.3)
    MalformedAttributeList { reason: String },
    /// Partial attribute with errors (RFC 7606)
    PartialAttributeError { attr_type: AttrType, reason: String },
    /// Malformed NLRI field (RFC 4271 §6.3, RFC 7606 §5.3 & §7.11). The UPDATE
    /// message was parseable up to the NLRI section, but the NLRI itself
    /// contained syntactic errors.
    ///
    /// A conformant receiver sends a NOTIFICATION with Invalid Network Field
    /// (session reset) for syntactically incorrect classic IPv4 NLRI/withdrawn
    /// fields, and disables the affected AFI/SAFI (or resets the session) for
    /// malformed multiprotocol NLRI (`mp_reach`/`mp_unreach`). The offline
    /// parser still returns partial data so callers can inspect or export the
    /// offending bytes.
    ///
    /// `nlri_type` distinguishes between the standard (IPv4 unicast) NLRI
    /// field and the multiprotocol NLRI carried inside MP_REACH/MP_UNREACH
    /// path attributes. `raw_bytes` preserves the offending NLRI bytes so
    /// callers can inspect or export them without re-encoding.
    MalformedNlri {
        /// "withdrawn", "announced", "mp_reach", or "mp_unreach"
        nlri_type: &'static str,
        /// Human-readable description of the parse error
        reason: String,
        /// Raw NLRI bytes as they appeared in the UPDATE message
        raw_bytes: Vec<u8>,
    },
    /// ROUTE-REFRESH message subtype other than 0, 1, or 2 (RFC 7313
    /// Section 5). A live speaker MUST ignore such a message and SHOULD log
    /// an error; the parser retains it raw and reports this warning.
    UnknownRouteRefreshSubtype { subtype: u8 },
    /// BoRR/EoRR ROUTE-REFRESH message (RFC 7313 subtype 1 or 2) whose body
    /// is not exactly 4 bytes. On the wire this is a fatal "Invalid Message
    /// Length" NOTIFICATION when the Enhanced Route Refresh capability was
    /// negotiated; MRT data carries no session context, so the parser
    /// retains the message and reports this warning instead.
    InvalidRouteRefreshLength {
        subtype: u8,
        /// Message body length excluding the 19-byte BGP header
        length: usize,
    },
    /// AS 0 in the OPEN My AS field (RFC 7607 §2). A conformant receiver
    /// aborts the connection with an OPEN Message Error / Bad Peer AS
    /// NOTIFICATION; the parser retains the parsed OPEN message.
    OpenMyAsZero,
    /// OPEN Hold Time is 1 or 2 (RFC 4271 §4.2 / §6.2; RFC 4271bis §5.2 /
    /// §8.3: Unacceptable Hold Time). A conformant receiver rejects the OPEN
    /// with error code 2, subcode 6; the parser retains the parsed OPEN message.
    OpenHoldTimeUnacceptable { hold_time: u16 },
    /// OPEN Version is not 4 (RFC 4271 §4.2 / §6.2: Unsupported Version
    /// Number). A conformant receiver rejects the OPEN with error code 2,
    /// subcode 1; the parser retains the parsed OPEN message.
    OpenUnsupportedVersion { version: u8 },
    /// OPEN BGP Identifier is 0.0.0.0 (RFC 4271 §6.2; RFC 6286 §2.2: Bad
    /// BGP Identifier). A conformant receiver rejects the OPEN with error
    /// code 2, subcode 3; the parser retains the parsed OPEN message.
    OpenBgpIdentifierZero,
    /// AS 0 present in AS_PATH (RFC 7607 §2, RFC 7606 §7.2). Malformed;
    /// treat-as-withdraw. The path is still decoded losslessly.
    AsPathContainsAs0,
    /// AS 0 present in AS4_PATH (RFC 7607 §2, RFC 6793 §6). Malformed;
    /// attribute discard. The path is still decoded losslessly.
    As4PathContainsAs0,
    /// AS 0 present in AGGREGATOR or AS4_AGGREGATOR (RFC 7607 §2, RFC 7606
    /// §7.7, RFC 6793 §6). Malformed; attribute discard.
    AggregatorContainsAs0 { attr_type: AttrType },
    /// AS_SET segment present in AS_PATH or AS4_PATH (RFC 9774 §3).
    /// Malformed unless AS_SET acceptance is configured; treat-as-withdraw.
    AsPathContainsAsSet { attr_type: AttrType },
    /// AS_CONFED_SET segment present in AS_PATH or AS4_PATH (RFC 9774 §3,
    /// RFC 5065 §3). Treat-as-withdraw.
    AsPathContainsConfedSet { attr_type: AttrType },
    /// MP_REACH_NLRI or MP_UNREACH_NLRI is not the first path attribute in
    /// the UPDATE (RFC 7606 §5.1 / draft-ietf-idr-bgp4-rfc4271bis §7.4.3.1).
    /// Sender-side conformance finding; receiver must still accept any order.
    MpAttributeNotFirst { attr_type: AttrType },
    /// More than one NLRI carrier present in the same UPDATE (non-empty
    /// WITHDRAWN ROUTES, non-empty NLRI, MP_REACH_NLRI, MP_UNREACH_NLRI).
    /// Sender-side conformance finding; receiver still processes the UPDATE.
    MultipleNlriCarriers { carrier_count: u8 },
    /// More than one ADD-PATH capability (code 69) instance in an OPEN
    /// message (RFC 7911 §4). Support for multiple AFI/SAFI pairs MUST be
    /// carried as multiple tuples inside a single ADD-PATH capability, not
    /// as multiple capability instances. Sender-side conformance finding;
    /// RFC 5492 §4 requires receivers to accept multiple capability instances,
    /// so the OPEN is retained and reported without an error action.
    MultipleAddPathCapabilities { capability_count: usize },
    /// One or more of the low four reserved bits of the Attribute Flags octet
    /// is set (RFC 4271 §4.3 / draft-ietf-idr-bgp4-rfc4271bis §5.3). Sender
    /// MUST set these bits to zero; receiver MUST ignore them.
    ReservedAttributeFlags { attr_type: AttrType, flags: u8 },
    /// One or more prefixes in an NLRI section have non-zero trailing bits after
    /// the prefix length (RFC 4271 §4.3 / draft-ietf-idr-bgp4-rfc4271bis §5.3).
    /// Emitted once per affected classic NLRI section, or once per carrying
    /// attribute occurrence for the MP sections, with that section's affected
    /// prefix count. Sender MUST zero these bits; receiver MUST disregard them.
    TrailingBitsNonZero {
        /// "withdrawn", "announced", "mp_reach", or "mp_unreach"
        nlri_type: &'static str,
        /// Zero-based occurrence of the carrying attribute among attributes of the same
        /// type; always 0 for the classic withdrawn and announced NLRI sections.
        attr_occurrence: usize,
        affected_prefixes: usize,
    },
    /// Multiple BGP Role capabilities (capability code 9) with the same value
    /// (RFC 9234 §4.1/§4.2). A sender MUST NOT advertise multiple versions of
    /// the BGP Role capability; a receiver considers identical duplicates a
    /// single capability and proceeds ([RFC 5492]).
    DuplicateRoleCapability { role: u8 },
    /// Multiple BGP Role capabilities (capability code 9) whose values differ
    /// (RFC 9234 §4.2). A conformant receiver MUST reject the connection using
    /// the Role Mismatch Notification (code 2, subcode 11).
    ConflictingRoleCapabilities { roles: Vec<u8> },
    /// NEXT_HOP attribute present in an UPDATE whose only NLRI is encoded in
    /// MP_REACH_NLRI (RFC 4760 §3). The sender SHOULD NOT include NEXT_HOP;
    /// the receiver SHOULD ignore the attribute.
    NextHopWithOnlyMpReach,
    /// MP_REACH_NLRI next-hop encoding is not valid for the attribute's
    /// AFI/SAFI (RFC 8950 §3). For <1/1>, <1/2>, and <1/4> the next hop is
    /// IPv4 (length 4) or IPv6 (length 16 or 32); for <1/128> and <1/129> a
    /// length of 24 or 48 is VPN-IPv6, while a plain 16/32-octet IPv6 next
    /// hop is the superseded RFC 5549 encoding. The next hop is still decoded
    /// by its length; RFC 7606 §7.11 calls for session reset or AFI/SAFI
    /// disable. A length that matches no next-hop encoding at all is reported
    /// as [`BgpValidationWarning::MpReachNextHopLengthMismatch`] instead.
    InvalidMpReachNextHop {
        afi: Afi,
        safi: Safi,
        next_hop_length: usize,
    },
    /// MP_REACH_NLRI next-hop length is not any defined next-hop encoding, so
    /// the NLRI that follows the next-hop field cannot be reliably located
    /// (RFC 4271bis §8.4.5.1). The attribute is malformed and the session
    /// reset approach MUST be used; the attribute stays raw and the next hop
    /// is not decoded.
    MpReachNextHopLengthMismatch {
        afi: Afi,
        safi: Safi,
        next_hop_length: usize,
    },
    /// VPN-IPv6 next hop Route Distinguisher is not zero (RFC 8950 §3: the
    /// 8-octet RD in a 24- or 48-octet next hop for <1/128> or <1/129> is set
    /// to zero). The decoded RD is preserved; RFC 7606 §7.11 calls for session
    /// reset or AFI/SAFI disable on a malformed MP_REACH attribute.
    VpnNextHopNonZeroRd {
        afi: Afi,
        safi: Safi,
        /// True when the non-zero RD belongs to the link-local half of a
        /// 48-octet next hop.
        link_local: bool,
    },
    /// Tunnel Encapsulation attribute value has trailing octets that do not
    /// form a Tunnel TLV header (RFC 9012 §13). Treat-as-withdraw.
    TunnelEncapMalformedAttribute { reason: String },
    /// A Tunnel TLV's sub-TLV sequence does not end on the TLV boundary: a
    /// dangling header octet or a sub-TLV length that overruns the TLV
    /// (RFC 9012 §13: the final octet of a TLV must be the final octet of its
    /// final sub-TLV). Treat-as-withdraw.
    TunnelEncapMalformedTlv { tunnel_type: u16, reason: String },
    /// A non-empty Tunnel Encapsulation attribute contains no valid TLV
    /// (RFC 9012 §13). Treat-as-withdraw.
    TunnelEncapNoValidTlvs { reason: String },
    /// A Tunnel Egress Endpoint sub-TLV is malformed (length/Address Family
    /// mismatch), or a Tunnel TLV on a listed AFI/SAFI does not carry exactly
    /// one Tunnel Egress Endpoint sub-TLV (RFC 9012 §3.1, §13). The receiver
    /// ignores and removes the TLV; when no valid TLV remains, a
    /// [`BgpValidationWarning::TunnelEncapNoValidTlvs`] finding carries the
    /// treat-as-withdraw action.
    TunnelEncapMalformedEgressEndpoint { tunnel_type: u16, reason: String },
    /// A recognized Tunnel sub-TLV carries a malformed value (UDP destination
    /// port 0, Protocol Type 0xFFFF, Embedded Label Handling other than 1/2,
    /// or an unparseable Prefix-SID value). RFC 9012 §13 treats a malformed
    /// sub-TLV as unrecognized: the sub-TLV is disregarded and the TLV kept.
    TunnelEncapMalformedSubTlv {
        tunnel_type: u16,
        sub_tlv_type: u8,
        reason: String,
    },
    /// A sub-TLV that RFC 9012 §13 permits only once occurs more than once in
    /// a Tunnel TLV. The TLV is not malformed and all occurrences are
    /// propagated; accessors use the first occurrence.
    TunnelEncapDuplicateSubTlv { tunnel_type: u16, sub_tlv_type: u8 },
    /// A sub-TLV is meaningless for the tunnel type or address family that
    /// carries it (RFC 9012 §3.3, §3.4.1, §3.5, §3.7, §13). The sub-TLV is
    /// disregarded but retained in the attribute.
    TunnelEncapDisregardedSubTlv {
        tunnel_type: u16,
        sub_tlv_type: u8,
        reason: String,
    },
    /// MP_REACH_NLRI next-hop length is not 0 for a Flow-Spec family
    /// (RFC 8955 §4: the Length of the Next-Hop Network Address MUST be set
    /// to 0). The NLRI is still decoded after skipping the stated bytes, and
    /// the decoded next hop is retained for lossless re-encoding.
    FlowSpecNextHopLengthNonZero {
        afi: Afi,
        safi: Safi,
        next_hop_length: usize,
    },
    /// A Flow-Spec NLRI entry is malformed: unknown component type,
    /// non-increasing component type order, invalid IPv6 prefix length/offset,
    /// or a MUST-level component encoding violated (RFC 8955 §4.2 / §10,
    /// RFC 8956 §3.1). RFC 7606 §7.11 calls for AFI/SAFI disable; the
    /// carrying attribute stays raw and lossless.
    MalformedFlowSpecNlri {
        afi: Afi,
        safi: Safi,
        /// "mp_reach" or "mp_unreach"
        nlri_type: &'static str,
        reason: String,
    },
    /// A Flow-Spec component uses a value length the RFC only SHOULD avoid
    /// (RFC 8955 §4.2.2.3-§4.2.2.10; RFC 8956 §3.3-§3.7). Decoding succeeds
    /// and the operators are preserved as encoded.
    FlowSpecNonRecommendedValueLength {
        afi: Afi,
        safi: Safi,
        component_type: u8,
        value_length: u8,
    },
    /// A BGP Prefix-SID attribute attached to an IPv4/IPv6 Labeled Unicast
    /// prefix has no Label-Index TLV (RFC 8669 §3.1, §4.1). The attribute is
    /// considered invalid and RFC 8669 §6 requires ignoring it (RFC 7606
    /// attribute discard); the parser retains the decoded attribute losslessly.
    PrefixSidMissingLabelIndex,
    /// A Label-Index TLV (type 1) or Originator SRGB TLV (type 3) has a value
    /// length that does not conform to its RFC 8669 §3.1/§3.2 layout. This
    /// makes the BGP Prefix-SID attribute malformed; RFC 8669 §6 requires
    /// attribute discard.
    PrefixSidMalformedTlv { tlv_type: u8, reason: String },
    /// A Label-Index TLV (type 1) or Originator SRGB TLV (type 3) was received
    /// for an AFI/SAFI combination other than IPv4/IPv6 Labeled Unicast; RFC
    /// 8669 §3.1/§3.2 requires it to be ignored.
    PrefixSidTlvIgnoredForFamily { tlv_type: u8, afi: u16, safi: u8 },
    /// A recognized single-occurrence BGP Prefix-SID TLV appears more than
    /// once. RFC 8669 §6 requires discarding all occurrences other than the
    /// first for the RFC 8669 TLVs; RFC 9252 §7 requires ignoring all but the
    /// first SRv6 L3/L2 Service TLV. The attribute continues to be processed.
    PrefixSidDuplicateTlv { tlv_type: u8 },
    /// An SRv6 Service TLV (type 5 or 6) is malformed: its length is less than
    /// 1, inconsistent with the attribute length, or a constituent Service /
    /// SID Information / Service Data Sub-Sub-TLV has an inconsistent length
    /// (RFC 9252 §7). The parser retains the raw TLV; a conformant receiver
    /// performs treat-as-withdraw.
    PrefixSidMalformedSrv6ServiceTlv { tlv_type: u8, reason: String },
    /// An SRv6 SID Structure Sub-Sub-TLV fails a semantic constraint from
    /// RFC 9252 §3.2.1, §5.1, §6.1.1, §6.1.2 or §7 (transposition fields,
    /// LBL/LNL/FL/AL bounds, SID bits in the transposed range, AL consistency
    /// with a known Endpoint Behavior, or transposition used where the route
    /// family has no label field). The path is ineligible; the parser keeps
    /// the decoded structure and SID for inspection.
    PrefixSidInvalidSidStructure { reason: String },
    /// An SRv6 SID has an unknown (or opaque) Endpoint Behavior and a
    /// non-zero Argument Length; RFC 9252 §3.2.1 requires the receiver to
    /// ignore that SID. The SID Information Sub-TLV is retained and
    /// [`crate::models::Srv6SidInformation::is_ignored`] reports the condition.
    PrefixSidIgnoredSidWithArguments {
        endpoint_behavior: u16,
        argument_length: u8,
    },
    /// Two BIER TLVs carry the same Sub-domain value (RFC 9793 §3). The entire
    /// BIER path attribute MUST be ignored; the decoded TLVs stay available for
    /// inspection and re-encode byte-identically.
    BierDuplicateSubDomain { sub_domain: u8 },
    /// A BIER Encapsulation sub-TLV is ignored because the label or BIFT-id
    /// associated with its Maximum SI exceeds the 20-bit range (RFC 9793 §3.1,
    /// §3.2).
    BierEncapSubTlvIgnored {
        sub_domain: u8,
        sub_tlv_type: u8,
        reason: String,
    },
    /// All BIER Encapsulation sub-TLVs of one type are ignored: a repeated
    /// BitString length inside one BIER TLV (`sub_domain` is `Some`), or an
    /// overlap among the ranges advertised by the same BFR (`sub_domain` is
    /// `None`) (RFC 9793 §3.1, §3.2).
    BierEncapSubTlvsIgnored {
        sub_domain: Option<u8>,
        sub_tlv_type: u8,
        reason: String,
    },
    /// A whole BIER TLV is ignored because the same BitString length is
    /// repeated across its non-MPLS Encapsulation sub-TLVs (RFC 9793 §3.2).
    BierTlvIgnored { sub_domain: u8, reason: String },
    /// More than one BIER Nexthop sub-TLV (type 4) appears in the same BIER TLV
    /// or Encapsulation sub-TLV (RFC 9793 §3.3).
    BierDuplicateNexthopSubTlv { sub_domain: u8 },
    /// The first AIGP TLV carries the maximum accumulated metric value
    /// 0xffffffffffffffff, which RFC 7311 §3.2 says SHOULD be considered
    /// malformed and discarded. The decoded attribute is retained losslessly.
    AigpMaxMetricValue,
    /// An NHC carries more than one identical Characteristic TLV (same code,
    /// length and value) (RFC 10093 §2.1). Sender-side finding; receivers must
    /// accept repeated instances.
    NhcDuplicateCharacteristic { code: u16 },
    /// NHC Characteristic TLVs are not in increasing Characteristic Code order
    /// (RFC 10093 §2.1). Sender-side finding; receivers must accept any order.
    NhcCharacteristicsOutOfOrder,
    /// An NHC accompanies an NLRI format that carries no next hop, such as
    /// Flow-Spec (RFC 10093 §2.2). Sender-side finding.
    NhcNextHopLessNlri { afi: u16, safi: u8 },
    /// An IPv6 NHC header next hop is link-local only and the NHC carries no
    /// valid BGPID TLV (RFC 10093 §2.2.1, §3.3.1). The next-hop match MUST be
    /// considered to have failed, so the NHC is discarded.
    NhcLinkLocalNextHopWithoutBgpId,
    /// The next hop in the NHC header does not match the next hop of the route
    /// (RFC 10093 §2.3). The NHC MUST be discarded without further processing.
    NhcNextHopMismatch {
        update_next_hop: Vec<u8>,
        nhc_next_hop: Vec<u8>,
    },
    /// A malformed NHC Characteristic TLV was ignored and removed (RFC 10093
    /// §2.4, §3.4). Other characteristics are processed as usual.
    NhcMalformedCharacteristic { code: u16, reason: String },
    /// More than one BGPID characteristic was present; instances beyond the
    /// first are disregarded and are not propagated further (RFC 10093 §3.4).
    NhcDuplicateBgpId,
    /// BGP message header Marker is not 16 octets of 0xFF (RFC 4271 §4.1,
    /// §6.1: Message Header Error / Connection Not Synchronized). The parser
    /// retains the parsed message; the finding is reported by
    /// `parse_bgp_message_with_warnings` and, for UPDATE messages, through
    /// `attributes.validation_warnings()`.
    MessageHeaderConnectionNotSynchronized,
    /// BGP message header Length exceeds the RFC 4271 §4.1 4096-octet limit
    /// for a message type other than OPEN (rejected as a parse error) or
    /// KEEPALIVE (fixed at 19 octets). RFC 8654 permits longer messages once
    /// the Extended Message capability is negotiated, which MRT data cannot
    /// show, so no receiver action is assigned.
    MessageHeaderLengthTooLarge { length: u16 },
    /// BGP message header Length disagrees with the octets present after the
    /// header (RFC 4271 §4.1: padding is not allowed; RFC 4271bis §5.1: the
    /// Length must have the smallest value required; RFC 6396 §4.4.2: one BGP
    /// message per BGP4MP_MESSAGE). The parser still reads the declared body
    /// clamped to the octets available.
    MessageHeaderLengthMismatch { declared: usize, actual: usize },
    /// OPEN carries more than one identical capability instance with the same
    /// Capability Code, Length and Value (RFC 4271bis §5.2.2.1). Sender-side
    /// finding; receivers must accept repeated instances.
    DuplicateCapability { capability_code: u8 },
    /// OPEN carries the Capabilities Optional Parameter (parameter type 2)
    /// more than once (RFC 4271bis §5.2.2.1). Sender-side finding; receivers
    /// must accept multiple Capabilities parameters.
    MultipleCapabilitiesParameters { parameter_count: usize },
    /// OPEN carries more than one Graceful Restart capability instance
    /// (RFC 4724 §3). Sender-side finding; the capabilities are retained.
    MultipleGracefulRestartCapabilities { capability_count: usize },
    /// OPEN carries an optional parameter type the parser does not recognize
    /// (RFC 4271 §6.2, RFC 4271bis §8.3: Unsupported Optional Parameters). The
    /// parameter value is preserved raw.
    UnsupportedOptionalParameter { parameter_type: u8 },
    /// An OPEN capability with a recognized code carries a value that failed
    /// typed decoding and was retained as raw bytes (RFC 4271 §6.2, RFC
    /// 4271bis §8.3: OPEN Message Error / Unspecific).
    MalformedCapabilityValue { capability_code: u8 },
    /// AS_CONFED_SEQUENCE and/or AS_CONFED_SET segments were removed from an
    /// AS4_PATH attribute (RFC 6793 §3, §6, RFC 4271bis §13.2.2.1). The
    /// remaining AS4_PATH segments are retained.
    As4PathConfedSegmentsDiscarded { removed: usize },
    /// NEXT_HOP is carried next to MP_REACH_NLRI in an UPDATE that also
    /// carries classic IPv4 NLRI (RFC 4271bis §7.1.1: an UPDATE with
    /// MP_REACH_NLRI MUST NOT carry NEXT_HOP). Sender-side finding; the
    /// attribute is retained.
    NextHopWithMpReach,
    /// NEXT_HOP is carried by an UPDATE that uses neither classic IPv4 NLRI
    /// nor MP_REACH_NLRI (RFC 4271bis §13.3.3: NEXT_HOP MUST NOT be included
    /// unless the legacy encoding is in use). Sender-side finding.
    NextHopWithoutLegacyNlri,
    /// A BMP Initiation or Termination message omits a TLV the RFC requires
    /// (Initiation sysDescr/sysName, RFC 7854 §4.3; Termination Reason,
    /// RFC 7854 §4.5). Sender-side finding; the parsed message is retained.
    BmpMissingRequiredTlv {
        /// "initiation" or "termination"
        message: &'static str,
        tlv_type: u16,
    },
    /// A BMP Route Mirroring message carries no TLV at all (RFC 7854 §4.7:
    /// at least one TLV SHOULD be included). Sender-side finding.
    BmpRouteMirroringNoTlvs,
    /// A BMP Route Mirroring message carries an Errored PDU Information TLV
    /// without a BGP Message TLV (RFC 7854 §4.7: a BGP Message TLV MUST also
    /// occur in the TLV list). Sender-side finding.
    BmpRouteMirroringErroredPduWithoutBgpMessage,
    /// A BMP Statistics Report carries zero statistics (RFC 7854 §4.8: at
    /// least one statistic MUST be carried). Sender-side finding.
    BmpStatsReportEmpty,
    /// The BGPsec_PATH attribute value is syntactically invalid: the
    /// Secure_Path Length or a Signature_Block Length is inconsistent with the
    /// value, the Secure_Path carries no Secure_Path Segment, or the
    /// Signature_Block sequence is empty or longer than two blocks (RFC 8205
    /// §3, §3.1, §3.2, §5.2 check 1). The attribute stays raw; RFC 8205 §5.2
    /// requires treat-as-withdraw.
    BgpsecPathMalformed {
        /// Human-readable description of the structural failure
        reason: String,
    },
    /// An UPDATE carries both BGPSEC_PATH and AS_PATH (RFC 8205 §3, §4.1,
    /// §5.2 step 4). The attributes are mutually exclusive;
    /// treat-as-withdraw.
    BgpsecPathWithAsPath,
    /// A BGPsec UPDATE advertises more than one prefix (RFC 8205 §4.1: a
    /// BGPsec UPDATE MUST advertise a route to only a single prefix).
    /// Treat-as-withdraw.
    BgpsecUpdateMultiplePrefixes {
        /// Number of prefixes carried by the UPDATE
        prefix_count: usize,
    },
    /// A BGPsec UPDATE carries classic NLRI instead of encoding its prefix in
    /// MP_REACH_NLRI (RFC 8205 §4.1). Treat-as-withdraw.
    BgpsecPrefixNotInMpReach,
    /// A Signature_Block does not contain one Signature Segment for each
    /// Secure_Path Segment (RFC 8205 §3.2, §5.2 check 3). Treat-as-withdraw.
    BgpsecSignatureSegmentCountMismatch {
        /// Algorithm Suite Identifier of the mismatched Signature_Block
        algorithm_suite: u8,
        /// Number of Secure_Path Segments in the Secure_Path
        secure_path_segments: usize,
        /// Number of Signature Segments carried in the block
        signature_segments: usize,
    },
    /// A Secure_Path Segment has unassigned Flags bits set (RFC 8205 §3.1:
    /// the sender MUST set them to 0 and the receiver ignores them).
    /// Sender-side finding; the Flags octet is preserved for re-encoding.
    BgpsecSecurePathUnassignedFlags {
        /// Raw Flags octet of the first offending Secure_Path Segment
        flags: u8,
    },
    /// OPEN carries a Long-Lived Graceful Restart capability (code 71)
    /// without a Graceful Restart capability (code 64) (RFC 9494 §3.1, §4.1,
    /// §4.5). A conformant receiver disregards the LLGR capability; the parsed
    /// OPEN is retained.
    LlgrWithoutGracefulRestart,
    /// A Cease NOTIFICATION carries Data on a subcode other than the
    /// Administrative Shutdown (2) or Administrative Reset (4) subcodes that
    /// RFC 9003 defines a Shutdown Communication for (RFC 9003 §2).
    InvalidShutdownCommunicationSubcode { subcode: u8 },
    /// The Length octet of an RFC 9003 Shutdown Communication disagrees with
    /// the number of octets present in the NOTIFICATION Data field.
    ShutdownCommunicationMalformedLength { declared: u8, actual: usize },
    /// The RFC 9003 Shutdown Communication payload is not valid UTF-8 (or is
    /// not the required UTF-8 shortest form) (RFC 9003 §2, §4).
    ShutdownCommunicationInvalidUtf8 { reason: String },
    /// A Finite State Machine Error NOTIFICATION subcode 1-3 must carry a
    /// 1-octet Data field naming the unexpected message type (RFC 6608 §4).
    UnexpectedMessageTypeDataLength { subcode: u8, length: usize },
    /// An extended community of the RFC 9832 Transport Class format (type 0x0a
    /// or 0x4a) carries a subtype other than 0x02 (Route Target). The community
    /// stays raw, and RFC 9832 §7.14 calls for treat-as-withdraw.
    TransportClassInvalidExtendedCommunity { subtype: u8, transitive: bool },
    /// A Flow-Spec route carries a redirect-to-IPv4 extended community
    /// (RFC 10085) while its AS_PATH contains an AS_SET or AS_CONFED_SET
    /// segment; the community is invalid and ignored (RFC 10085 §2.1).
    FlowSpecRedirectToIpv4Ignored,
    /// A Flow-Spec route carries an IPv6 redirect-to-IPv6 extended community
    /// (RFC 10085) while its AS_PATH contains an AS_SET or AS_CONFED_SET
    /// segment; the community is invalid and ignored (RFC 10085 §2.1).
    FlowSpecRedirectToIpv6Ignored,
    /// A BGP CT route (SAFI 76) carries a BGP Prefix-SID SRv6 Service TLV with
    /// a non-zero SRv6 Transposition Offset or Length (RFC 9832 §11.3.2.1:
    /// the transposition scheme MUST NOT be used with BGP CT towards MPLS-only
    /// devices).
    ClassfulTransportPrefixSidTransposition,
    /// A BMP Statistics Report TLV carries a Stat Len that disagrees with the
    /// RFC 9972 §3.1 layout (8 octets for a global statistic, 11 octets for a
    /// per-AFI/SAFI statistic).
    BmpStatsInvalidLength {
        stat_type: u16,
        stat_len: u16,
        expected: u16,
    },
    /// A global BMP statistic appears more than once in one Statistics Report
    /// (RFC 9972 §3.1).
    BmpStatsDuplicateGlobal { stat_type: u16 },
    /// A per-AFI/SAFI BMP statistic repeats the same (AFI, SAFI) pair in one
    /// Statistics Report (RFC 9972 §3.1).
    BmpStatsDuplicateAfiSafi { stat_type: u16, afi: u16, safi: u8 },
    /// A BMP Statistics Report carries a Loc-RIB statistic without Peer Type 3,
    /// or a Loc-RIB Peer Type with a statistic that only applies to a per-peer
    /// view (RFC 9972 §3.1, §5).
    BmpStatsPeerTypeMismatch { stat_type: u16 },
    /// The sum of per-AFI/SAFI BMP statistics disagrees with the corresponding
    /// global statistic in one Statistics Report (RFC 9972 §5 SHOULD log, MUST
    /// NOT disrupt the message).
    BmpStatsCountDiscrepancy {
        global_stat_type: u16,
        global_value: u64,
        per_afi_sum: u64,
    },
    /// A BMP Peer Up VRF/Table Name TLV (type 3) length is outside the RFC 9736
    /// §3.3 / RFC 9069 §5.2.1 range of 1 to 255 bytes.
    BmpPeerUpInvalidVrTableNameLength { info_len: u16 },
    /// A BMP Peer Up VRF/Table Name TLV (type 3) value is not valid UTF-8
    /// (RFC 9736 §3.3).
    BmpPeerUpInvalidVrTableNameUtf8 { info_len: u16 },
    /// A BMP Loc-RIB Peer Up Sent OPEN omits the 4-octet ASN capability
    /// (code 65) required by RFC 9069 §5.2.
    BmpLocalRibPeerUpMissingFourOctetAs,
    /// A BMP Loc-RIB Peer Up OPEN message does not indicate the address family
    /// capabilities (RFC 9069 §6.1.1).
    BmpLocalRibPeerUpMissingAddressFamily,
    /// A BMP Loc-RIB Peer Down Notification does not use reason code 6
    /// (RFC 9069 §5.3).
    BmpLocalRibPeerDownInvalidReason { reason: u8 },
    /// A BMP Route Monitoring message conveys a locally sourced route (empty
    /// AS_PATH) with a Peer Type other than the Loc-RIB Instance Peer Type
    /// (RFC 9069 §4.2).
    BmpLocallySourcedRouteNotLocalRib,
    /// An Address Prefix ORF entry (ROUTE-REFRESH, ORF-Type 64) carries a
    /// Maxlen greater than the maximum host address length of the message's
    /// address family (RFC 5292 §2).
    RouteRefreshOrfInvalidMaxLen {
        orf_type: u8,
        max_len: u8,
        max_afi_len: u8,
    },
    /// The trailing ORF data of a ROUTE-REFRESH message cannot be decoded
    /// (RFC 5291 §4, RFC 5292 §2).
    RouteRefreshOrfMalformed { reason: String },
    /// A GEO_PEER_TABLE collector or peer coordinate pair mixes WGS84
    /// coordinates with NAN values (RFC 6397 §4.1). `peer_index` is `None`
    /// for the Collector coordinates and `Some(index)` for a Peer entry.
    GeoPeerTableMixedNanCoordinates { peer_index: Option<usize> },
}

/// Requirement level of an RFC clause behind a validation rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum RequirementLevel {
    Must,
    MustNot,
    Should,
    ShouldNot,
    May,
}

/// Speaker side an RFC clause constrains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum RuleSide {
    Sender,
    Receiver,
    Both,
}

/// One RFC clause reference for a validation rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct RfcRef {
    /// RFC number (e.g. `"RFC 7606"`) or draft name.
    pub rfc: &'static str,
    /// Section number inside the RFC (e.g. `"3(c)"`, `"8.4.5.1"`).
    pub section: &'static str,
    pub level: RequirementLevel,
    pub side: RuleSide,
}

/// Static receiver-action metadata for a validation rule.
///
/// Rules whose action depends on the warning payload list every action that
/// [`BgpValidationWarning::action`] can return; `action()` remains the
/// authoritative payload-dependent resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum RuleAction {
    Fixed(ValidationAction),
    ByPayload(&'static [ValidationAction]),
}

/// Static metadata for one [`BgpValidationWarning`] rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct ValidationRule {
    /// Stable identifier, identical to [`BgpValidationWarning::code`].
    pub code: &'static str,
    /// RFC clauses this rule implements.
    pub rfc_refs: &'static [RfcRef],
    pub action: RuleAction,
}

const fn rfc_ref(
    rfc: &'static str,
    section: &'static str,
    level: RequirementLevel,
    side: RuleSide,
) -> RfcRef {
    RfcRef {
        rfc,
        section,
        level,
        side,
    }
}

#[repr(usize)]
#[derive(Clone, Copy)]
enum RuleId {
    AttributeFlagsError,
    AttributeLengthError,
    MissingWellKnownAttribute,
    UnrecognizedWellKnownAttribute,
    InvalidOriginAttribute,
    InvalidNextHopAttribute,
    MalformedAsPath,
    OptionalAttributeError,
    DuplicateAttribute,
    InvalidNetworkField,
    MalformedAttributeList,
    PartialAttributeError,
    MalformedNlri,
    UnknownRouteRefreshSubtype,
    InvalidRouteRefreshLength,
    OpenMyAsZero,
    OpenHoldTimeUnacceptable,
    OpenUnsupportedVersion,
    OpenBgpIdentifierZero,
    AsPathContainsAs0,
    As4PathContainsAs0,
    AggregatorContainsAs0,
    AsPathContainsAsSet,
    AsPathContainsConfedSet,
    MpAttributeNotFirst,
    MultipleNlriCarriers,
    MultipleAddPathCapabilities,
    ReservedAttributeFlags,
    TrailingBitsNonZero,
    DuplicateRoleCapability,
    ConflictingRoleCapabilities,
    NextHopWithOnlyMpReach,
    InvalidMpReachNextHop,
    MpReachNextHopLengthMismatch,
    VpnNextHopNonZeroRd,
    TunnelEncapMalformedAttribute,
    TunnelEncapMalformedTlv,
    TunnelEncapNoValidTlvs,
    TunnelEncapMalformedEgressEndpoint,
    TunnelEncapMalformedSubTlv,
    TunnelEncapDuplicateSubTlv,
    TunnelEncapDisregardedSubTlv,
    FlowSpecNextHopLengthNonZero,
    MalformedFlowSpecNlri,
    FlowSpecNonRecommendedValueLength,
    PrefixSidMissingLabelIndex,
    PrefixSidMalformedTlv,
    PrefixSidTlvIgnoredForFamily,
    PrefixSidDuplicateTlv,
    PrefixSidMalformedSrv6ServiceTlv,
    PrefixSidInvalidSidStructure,
    PrefixSidIgnoredSidWithArguments,
    BierDuplicateSubDomain,
    BierEncapSubTlvIgnored,
    BierEncapSubTlvsIgnored,
    BierTlvIgnored,
    BierDuplicateNexthopSubTlv,
    AigpMaxMetricValue,
    NhcDuplicateCharacteristic,
    NhcCharacteristicsOutOfOrder,
    NhcNextHopLessNlri,
    NhcLinkLocalNextHopWithoutBgpId,
    NhcNextHopMismatch,
    NhcMalformedCharacteristic,
    NhcDuplicateBgpId,
    MessageHeaderConnectionNotSynchronized,
    MessageHeaderLengthTooLarge,
    MessageHeaderLengthMismatch,
    DuplicateCapability,
    MultipleCapabilitiesParameters,
    MultipleGracefulRestartCapabilities,
    UnsupportedOptionalParameter,
    MalformedCapabilityValue,
    As4PathConfedSegmentsDiscarded,
    NextHopWithMpReach,
    NextHopWithoutLegacyNlri,
    BmpMissingRequiredTlv,
    BmpRouteMirroringNoTlvs,
    BmpRouteMirroringErroredPduWithoutBgpMessage,
    BmpStatsReportEmpty,
    BgpsecPathMalformed,
    BgpsecPathWithAsPath,
    BgpsecUpdateMultiplePrefixes,
    BgpsecPrefixNotInMpReach,
    BgpsecSignatureSegmentCountMismatch,
    BgpsecSecurePathUnassignedFlags,
    LlgrWithoutGracefulRestart,
    InvalidShutdownCommunicationSubcode,
    ShutdownCommunicationMalformedLength,
    ShutdownCommunicationInvalidUtf8,
    UnexpectedMessageTypeDataLength,
    TransportClassInvalidExtendedCommunity,
    FlowSpecRedirectToIpv4Ignored,
    FlowSpecRedirectToIpv6Ignored,
    ClassfulTransportPrefixSidTransposition,
    BmpStatsInvalidLength,
    BmpStatsDuplicateGlobal,
    BmpStatsDuplicateAfiSafi,
    BmpStatsPeerTypeMismatch,
    BmpStatsCountDiscrepancy,
    BmpPeerUpInvalidVrTableNameLength,
    BmpPeerUpInvalidVrTableNameUtf8,
    BmpLocalRibPeerUpMissingFourOctetAs,
    BmpLocalRibPeerUpMissingAddressFamily,
    BmpLocalRibPeerDownInvalidReason,
    BmpLocallySourcedRouteNotLocalRib,
    RouteRefreshOrfInvalidMaxLen,
    RouteRefreshOrfMalformed,
    GeoPeerTableMixedNanCoordinates,
}

use RequirementLevel::{Must, MustNot, Should, ShouldNot};
use RuleSide::{Both, Receiver, Sender};
use ValidationAction::{AfiSafiDisable, AttributeDiscard, SessionReset, TreatAsWithdraw};

static VALIDATION_RULES: [ValidationRule; 109] = [
    ValidationRule {
        code: "attribute_flags_error",
        rfc_refs: &[
            rfc_ref("RFC 7606", "3(c)", Must, Receiver),
            rfc_ref("RFC 4271", "6.3", Must, Receiver),
        ],
        action: RuleAction::ByPayload(&[TreatAsWithdraw, AttributeDiscard]),
    },
    ValidationRule {
        code: "attribute_length_error",
        rfc_refs: &[
            rfc_ref("RFC 7606", "3(d)", Must, Receiver),
            rfc_ref("RFC 4271", "6.3", Must, Receiver),
        ],
        action: RuleAction::ByPayload(&[TreatAsWithdraw, AfiSafiDisable, AttributeDiscard]),
    },
    ValidationRule {
        code: "missing_well_known_attribute",
        rfc_refs: &[
            rfc_ref("RFC 7606", "3(a)", Must, Receiver),
            rfc_ref("RFC 4271", "6.3", Must, Receiver),
        ],
        action: RuleAction::Fixed(TreatAsWithdraw),
    },
    ValidationRule {
        code: "unrecognized_well_known_attribute",
        rfc_refs: &[
            rfc_ref("RFC 4271", "6.3", Must, Receiver),
            rfc_ref("RFC 7606", "3(e)", Must, Receiver),
        ],
        action: RuleAction::Fixed(TreatAsWithdraw),
    },
    ValidationRule {
        code: "invalid_origin_attribute",
        rfc_refs: &[
            rfc_ref("RFC 4271", "6.3", Must, Receiver),
            rfc_ref("RFC 7606", "7.1", Must, Receiver),
        ],
        action: RuleAction::Fixed(TreatAsWithdraw),
    },
    ValidationRule {
        code: "invalid_next_hop_attribute",
        rfc_refs: &[
            rfc_ref("RFC 4271", "6.3", Must, Receiver),
            rfc_ref("RFC 7606", "7.3", Must, Receiver),
        ],
        action: RuleAction::Fixed(TreatAsWithdraw),
    },
    ValidationRule {
        code: "malformed_as_path",
        rfc_refs: &[
            rfc_ref("RFC 7606", "7.2", Must, Receiver),
            rfc_ref("RFC 4271", "6.3", Must, Receiver),
        ],
        action: RuleAction::Fixed(TreatAsWithdraw),
    },
    ValidationRule {
        code: "optional_attribute_error",
        rfc_refs: &[
            rfc_ref("RFC 4271", "6.3", Must, Receiver),
            rfc_ref("RFC 7606", "3", Must, Receiver),
        ],
        action: RuleAction::ByPayload(&[TreatAsWithdraw, AfiSafiDisable, AttributeDiscard]),
    },
    ValidationRule {
        code: "duplicate_attribute",
        rfc_refs: &[
            rfc_ref("RFC 4271", "6.3", Must, Receiver),
            rfc_ref("RFC 7606", "3(g)", Must, Receiver),
        ],
        action: RuleAction::ByPayload(&[AttributeDiscard, SessionReset]),
    },
    ValidationRule {
        code: "invalid_network_field",
        rfc_refs: &[rfc_ref("RFC 4271", "6.3", Must, Receiver)],
        action: RuleAction::Fixed(SessionReset),
    },
    ValidationRule {
        code: "malformed_attribute_list",
        rfc_refs: &[
            rfc_ref("RFC 4271", "6.3", Must, Receiver),
            rfc_ref("RFC 7606", "3(e)", Must, Receiver),
        ],
        action: RuleAction::Fixed(TreatAsWithdraw),
    },
    ValidationRule {
        code: "partial_attribute_error",
        rfc_refs: &[rfc_ref("RFC 7606", "3", Must, Receiver)],
        action: RuleAction::ByPayload(&[TreatAsWithdraw, AfiSafiDisable, AttributeDiscard]),
    },
    ValidationRule {
        code: "malformed_nlri",
        rfc_refs: &[
            rfc_ref("RFC 4271", "6.3", Must, Receiver),
            rfc_ref("RFC 7606", "5.3", Must, Receiver),
            rfc_ref("RFC 7606", "7.11", Must, Receiver),
        ],
        action: RuleAction::ByPayload(&[SessionReset, AfiSafiDisable]),
    },
    ValidationRule {
        code: "unknown_route_refresh_subtype",
        rfc_refs: &[rfc_ref("RFC 7313", "5", Should, Receiver)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "invalid_route_refresh_length",
        rfc_refs: &[rfc_ref("RFC 7313", "5", Must, Receiver)],
        action: RuleAction::Fixed(SessionReset),
    },
    ValidationRule {
        code: "open_my_as_zero",
        rfc_refs: &[rfc_ref("RFC 7607", "2", Must, Receiver)],
        action: RuleAction::Fixed(SessionReset),
    },
    ValidationRule {
        code: "open_hold_time_unacceptable",
        rfc_refs: &[
            rfc_ref("RFC 4271", "4.2", Must, Receiver),
            rfc_ref("RFC 4271", "6.2", Must, Receiver),
            rfc_ref("draft-ietf-idr-bgp4-rfc4271bis", "8.3", Must, Receiver),
        ],
        action: RuleAction::Fixed(SessionReset),
    },
    ValidationRule {
        code: "open_unsupported_version",
        rfc_refs: &[
            rfc_ref("RFC 4271", "4.2", Must, Receiver),
            rfc_ref("RFC 4271", "6.2", Must, Receiver),
        ],
        action: RuleAction::Fixed(SessionReset),
    },
    ValidationRule {
        code: "open_bgp_identifier_zero",
        rfc_refs: &[
            rfc_ref("RFC 4271", "6.2", Must, Receiver),
            rfc_ref("RFC 6286", "2.2", Must, Receiver),
        ],
        action: RuleAction::Fixed(SessionReset),
    },
    ValidationRule {
        code: "as_path_contains_as0",
        rfc_refs: &[
            rfc_ref("RFC 7607", "2", Must, Receiver),
            rfc_ref("RFC 7606", "7.2", Must, Receiver),
        ],
        action: RuleAction::Fixed(TreatAsWithdraw),
    },
    ValidationRule {
        code: "as4_path_contains_as0",
        rfc_refs: &[
            rfc_ref("RFC 7607", "2", Must, Receiver),
            rfc_ref("RFC 6793", "6", Must, Receiver),
        ],
        action: RuleAction::Fixed(AttributeDiscard),
    },
    ValidationRule {
        code: "aggregator_contains_as0",
        rfc_refs: &[
            rfc_ref("RFC 7607", "2", Must, Receiver),
            rfc_ref("RFC 7606", "7.7", Must, Receiver),
            rfc_ref("RFC 6793", "6", Must, Receiver),
        ],
        action: RuleAction::Fixed(AttributeDiscard),
    },
    ValidationRule {
        code: "as_path_contains_as_set",
        rfc_refs: &[rfc_ref("RFC 9774", "3", Must, Receiver)],
        action: RuleAction::Fixed(TreatAsWithdraw),
    },
    ValidationRule {
        code: "as_path_contains_confed_set",
        rfc_refs: &[
            rfc_ref("RFC 9774", "3", Must, Receiver),
            rfc_ref("RFC 5065", "3", Must, Receiver),
        ],
        action: RuleAction::Fixed(TreatAsWithdraw),
    },
    ValidationRule {
        code: "mp_attribute_not_first",
        rfc_refs: &[
            rfc_ref("RFC 7606", "5.1", Must, Sender),
            rfc_ref("draft-ietf-idr-bgp4-rfc4271bis", "7.1.1", Must, Sender),
            rfc_ref("draft-ietf-idr-bgp4-rfc4271bis", "7.1.2", Must, Sender),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "multiple_nlri_carriers",
        rfc_refs: &[rfc_ref("RFC 7606", "5.1", Must, Sender)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "multiple_add_path_capabilities",
        rfc_refs: &[
            rfc_ref("RFC 7911", "4", MustNot, Sender),
            rfc_ref("RFC 5492", "4", Must, Receiver),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "reserved_attribute_flags",
        rfc_refs: &[
            rfc_ref("RFC 4271", "4.3", Must, Both),
            rfc_ref("draft-ietf-idr-bgp4-rfc4271bis", "5.3", Must, Both),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "trailing_bits_nonzero",
        rfc_refs: &[
            rfc_ref("RFC 4271", "4.3", Must, Both),
            rfc_ref("draft-ietf-idr-bgp4-rfc4271bis", "5.3", Must, Both),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "duplicate_role_capability",
        rfc_refs: &[
            rfc_ref("RFC 9234", "4.1", MustNot, Sender),
            rfc_ref("RFC 5492", "4", Must, Receiver),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "conflicting_role_capabilities",
        rfc_refs: &[rfc_ref("RFC 9234", "4.2", Must, Receiver)],
        action: RuleAction::Fixed(SessionReset),
    },
    ValidationRule {
        code: "next_hop_with_only_mp_reach",
        rfc_refs: &[
            rfc_ref("RFC 4760", "3", ShouldNot, Sender),
            rfc_ref("RFC 4760", "3", Should, Receiver),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "invalid_mp_reach_next_hop",
        rfc_refs: &[
            rfc_ref("RFC 8950", "3", Must, Receiver),
            rfc_ref("RFC 7606", "7.11", Must, Receiver),
        ],
        action: RuleAction::Fixed(AfiSafiDisable),
    },
    ValidationRule {
        code: "mp_reach_next_hop_length_mismatch",
        rfc_refs: &[rfc_ref(
            "draft-ietf-idr-bgp4-rfc4271bis",
            "8.4.5.1",
            Must,
            Receiver,
        )],
        action: RuleAction::Fixed(SessionReset),
    },
    ValidationRule {
        code: "vpn_next_hop_nonzero_rd",
        rfc_refs: &[
            rfc_ref("RFC 8950", "3", Must, Receiver),
            rfc_ref("RFC 7606", "7.11", Must, Receiver),
        ],
        action: RuleAction::Fixed(AfiSafiDisable),
    },
    ValidationRule {
        code: "tunnel_encap_malformed_attribute",
        rfc_refs: &[rfc_ref("RFC 9012", "13", Must, Receiver)],
        action: RuleAction::Fixed(TreatAsWithdraw),
    },
    ValidationRule {
        code: "tunnel_encap_malformed_tlv",
        rfc_refs: &[rfc_ref("RFC 9012", "13", Must, Receiver)],
        action: RuleAction::Fixed(TreatAsWithdraw),
    },
    ValidationRule {
        code: "tunnel_encap_no_valid_tlvs",
        rfc_refs: &[rfc_ref("RFC 9012", "13", Must, Receiver)],
        action: RuleAction::Fixed(TreatAsWithdraw),
    },
    ValidationRule {
        code: "tunnel_encap_malformed_egress_endpoint",
        rfc_refs: &[
            rfc_ref("RFC 9012", "3.1", Must, Receiver),
            rfc_ref("RFC 9012", "13", Must, Receiver),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "tunnel_encap_malformed_sub_tlv",
        rfc_refs: &[
            rfc_ref("RFC 9012", "3.3.2", Must, Receiver),
            rfc_ref("RFC 9012", "3.4.1", Must, Receiver),
            rfc_ref("RFC 9012", "3.5", Must, Receiver),
            rfc_ref("RFC 9012", "13", Must, Receiver),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "tunnel_encap_duplicate_sub_tlv",
        rfc_refs: &[
            rfc_ref("RFC 9012", "13", MustNot, Sender),
            rfc_ref("RFC 9012", "13", Must, Receiver),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "tunnel_encap_disregarded_sub_tlv",
        rfc_refs: &[
            rfc_ref("RFC 9012", "3.3", Must, Receiver),
            rfc_ref("RFC 9012", "3.4.1", Must, Receiver),
            rfc_ref("RFC 9012", "3.5", Must, Receiver),
            rfc_ref("RFC 9012", "3.7", Must, Receiver),
            rfc_ref("RFC 9012", "13", Must, Receiver),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "flowspec_next_hop_length_nonzero",
        rfc_refs: &[
            rfc_ref("RFC 8955", "4", Must, Sender),
            rfc_ref("RFC 7606", "7.11", Must, Receiver),
        ],
        action: RuleAction::Fixed(AfiSafiDisable),
    },
    ValidationRule {
        code: "malformed_flow_spec_nlri",
        rfc_refs: &[
            rfc_ref("RFC 8955", "4.2", Must, Receiver),
            rfc_ref("RFC 8955", "10", Must, Receiver),
            rfc_ref("RFC 8956", "3.1", Must, Receiver),
            rfc_ref("RFC 7606", "7.11", Must, Receiver),
        ],
        action: RuleAction::Fixed(AfiSafiDisable),
    },
    ValidationRule {
        code: "flowspec_non_recommended_value_length",
        rfc_refs: &[
            rfc_ref("RFC 8955", "4.2.2.3", Should, Sender),
            rfc_ref("RFC 8955", "4.2.2.4", Should, Sender),
            rfc_ref("RFC 8955", "4.2.2.5", Should, Sender),
            rfc_ref("RFC 8955", "4.2.2.6", Should, Sender),
            rfc_ref("RFC 8955", "4.2.2.7", Should, Sender),
            rfc_ref("RFC 8955", "4.2.2.8", Should, Sender),
            rfc_ref("RFC 8955", "4.2.2.10", Should, Sender),
            rfc_ref("RFC 8956", "3.3", Should, Sender),
            rfc_ref("RFC 8956", "3.4", Should, Sender),
            rfc_ref("RFC 8956", "3.5", Should, Sender),
            rfc_ref("RFC 8956", "3.7", Should, Sender),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "prefix_sid_missing_label_index",
        rfc_refs: &[
            rfc_ref("RFC 8669", "3.1", Must, Receiver),
            rfc_ref("RFC 8669", "4.1", Must, Receiver),
            rfc_ref("RFC 8669", "6", Must, Receiver),
        ],
        action: RuleAction::Fixed(AttributeDiscard),
    },
    ValidationRule {
        code: "prefix_sid_malformed_tlv",
        rfc_refs: &[
            rfc_ref("RFC 8669", "3.1", Must, Receiver),
            rfc_ref("RFC 8669", "3.2", Must, Receiver),
            rfc_ref("RFC 8669", "6", Must, Receiver),
        ],
        action: RuleAction::Fixed(AttributeDiscard),
    },
    ValidationRule {
        code: "prefix_sid_tlv_ignored_for_family",
        rfc_refs: &[
            rfc_ref("RFC 8669", "3.1", Must, Receiver),
            rfc_ref("RFC 8669", "3.2", Must, Receiver),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "prefix_sid_duplicate_tlv",
        rfc_refs: &[
            rfc_ref("RFC 8669", "6", Must, Receiver),
            rfc_ref("RFC 9252", "7", Must, Receiver),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "prefix_sid_malformed_srv6_service_tlv",
        rfc_refs: &[rfc_ref("RFC 9252", "7", Must, Receiver)],
        action: RuleAction::Fixed(TreatAsWithdraw),
    },
    ValidationRule {
        code: "prefix_sid_invalid_sid_structure",
        rfc_refs: &[
            rfc_ref("RFC 9252", "3.2.1", Must, Receiver),
            rfc_ref("RFC 9252", "5.1", Must, Receiver),
            rfc_ref("RFC 9252", "5.2", Must, Receiver),
            rfc_ref("RFC 9252", "6.1.1", Must, Receiver),
            rfc_ref("RFC 9252", "6.1.2", Must, Receiver),
            rfc_ref("RFC 9252", "7", Must, Receiver),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "prefix_sid_ignored_sid_with_arguments",
        rfc_refs: &[rfc_ref("RFC 9252", "3.2.1", Must, Receiver)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "bier_duplicate_sub_domain",
        rfc_refs: &[rfc_ref("RFC 9793", "3", Must, Receiver)],
        action: RuleAction::Fixed(ValidationAction::AttributeDiscard),
    },
    ValidationRule {
        code: "bier_encap_sub_tlv_ignored",
        rfc_refs: &[
            rfc_ref("RFC 9793", "3.1", Must, Receiver),
            rfc_ref("RFC 9793", "3.2", Must, Receiver),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "bier_encap_sub_tlvs_ignored",
        rfc_refs: &[
            rfc_ref("RFC 9793", "3.1", Must, Receiver),
            rfc_ref("RFC 9793", "3.1", MustNot, Receiver),
            rfc_ref("RFC 9793", "3.2", Must, Receiver),
            rfc_ref("RFC 9793", "3.2", MustNot, Receiver),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "bier_tlv_ignored",
        rfc_refs: &[rfc_ref("RFC 9793", "3.2", Must, Receiver)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "bier_duplicate_nexthop_sub_tlv",
        rfc_refs: &[rfc_ref("RFC 9793", "3.3", MustNot, Sender)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "aigp_max_metric_value",
        rfc_refs: &[rfc_ref("RFC 7311", "3.2", Should, Receiver)],
        action: RuleAction::Fixed(AttributeDiscard),
    },
    ValidationRule {
        code: "nhc_duplicate_characteristic",
        rfc_refs: &[rfc_ref("RFC 10093", "2.1", MustNot, Sender)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "nhc_characteristics_out_of_order",
        rfc_refs: &[rfc_ref("RFC 10093", "2.1", Must, Sender)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "nhc_next_hop_less_nlri",
        rfc_refs: &[rfc_ref("RFC 10093", "2.2", MustNot, Sender)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "nhc_link_local_next_hop_without_bgp_id",
        rfc_refs: &[
            rfc_ref("RFC 10093", "2.2.1", Must, Sender),
            rfc_ref("RFC 10093", "3.3.1", Must, Receiver),
        ],
        action: RuleAction::Fixed(AttributeDiscard),
    },
    ValidationRule {
        code: "nhc_next_hop_mismatch",
        rfc_refs: &[rfc_ref("RFC 10093", "2.3", Must, Receiver)],
        action: RuleAction::Fixed(AttributeDiscard),
    },
    ValidationRule {
        code: "nhc_malformed_characteristic",
        rfc_refs: &[
            rfc_ref("RFC 10093", "2.4", Should, Receiver),
            rfc_ref("RFC 10093", "3.4", Must, Receiver),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "nhc_duplicate_bgp_id",
        rfc_refs: &[rfc_ref("RFC 10093", "3.4", Must, Receiver)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "message_header_connection_not_synchronized",
        rfc_refs: &[
            rfc_ref("RFC 4271", "4.1", Must, Both),
            rfc_ref("RFC 4271", "6.1", Must, Receiver),
            rfc_ref("draft-ietf-idr-bgp4-rfc4271bis", "5.1", Must, Both),
            rfc_ref("draft-ietf-idr-bgp4-rfc4271bis", "8.2", Must, Receiver),
        ],
        action: RuleAction::Fixed(SessionReset),
    },
    ValidationRule {
        code: "message_header_length_too_large",
        rfc_refs: &[
            rfc_ref("RFC 4271", "4.1", Must, Both),
            rfc_ref("draft-ietf-idr-bgp4-rfc4271bis", "5.1", Must, Both),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "message_header_length_mismatch",
        rfc_refs: &[
            rfc_ref("RFC 4271", "4.1", Must, Sender),
            rfc_ref("draft-ietf-idr-bgp4-rfc4271bis", "5.1", Must, Sender),
            rfc_ref("RFC 6396", "4.4.2", Must, Sender),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "duplicate_capability",
        rfc_refs: &[
            rfc_ref(
                "draft-ietf-idr-bgp4-rfc4271bis",
                "5.2.2.1",
                ShouldNot,
                Sender,
            ),
            rfc_ref("draft-ietf-idr-bgp4-rfc4271bis", "5.2.2.1", Must, Receiver),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "multiple_capabilities_parameters",
        rfc_refs: &[
            rfc_ref("draft-ietf-idr-bgp4-rfc4271bis", "5.2.2.1", MustNot, Sender),
            rfc_ref("draft-ietf-idr-bgp4-rfc4271bis", "5.2.2.1", Must, Receiver),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "multiple_graceful_restart_capabilities",
        rfc_refs: &[rfc_ref("RFC 4724", "3", MustNot, Sender)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "unsupported_optional_parameter",
        rfc_refs: &[
            rfc_ref("RFC 4271", "6.2", Must, Receiver),
            rfc_ref("draft-ietf-idr-bgp4-rfc4271bis", "8.3", Must, Receiver),
        ],
        action: RuleAction::Fixed(SessionReset),
    },
    ValidationRule {
        code: "malformed_capability_value",
        rfc_refs: &[
            rfc_ref("RFC 4271", "6.2", Must, Receiver),
            rfc_ref("draft-ietf-idr-bgp4-rfc4271bis", "8.3", Must, Receiver),
        ],
        action: RuleAction::Fixed(SessionReset),
    },
    ValidationRule {
        code: "as4_path_confed_segments_discarded",
        rfc_refs: &[
            rfc_ref("RFC 6793", "3", MustNot, Both),
            rfc_ref("RFC 6793", "6", MustNot, Sender),
            rfc_ref("RFC 6793", "6", Must, Receiver),
            rfc_ref(
                "draft-ietf-idr-bgp4-rfc4271bis",
                "13.2.2.1",
                MustNot,
                Sender,
            ),
            rfc_ref("draft-ietf-idr-bgp4-rfc4271bis", "13.2.2.1", Must, Receiver),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "next_hop_with_mp_reach",
        rfc_refs: &[rfc_ref(
            "draft-ietf-idr-bgp4-rfc4271bis",
            "7.1.1",
            MustNot,
            Sender,
        )],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "next_hop_without_legacy_nlri",
        rfc_refs: &[rfc_ref(
            "draft-ietf-idr-bgp4-rfc4271bis",
            "13.3.3",
            MustNot,
            Sender,
        )],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "bmp_missing_required_tlv",
        rfc_refs: &[
            rfc_ref("RFC 7854", "4.3", Must, Sender),
            rfc_ref("RFC 7854", "4.5", Must, Sender),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "bmp_route_mirroring_no_tlvs",
        rfc_refs: &[rfc_ref("RFC 7854", "4.7", Should, Sender)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "bmp_route_mirroring_errored_pdu_without_bgp_message",
        rfc_refs: &[rfc_ref("RFC 7854", "4.7", Must, Sender)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "bmp_stats_report_empty",
        rfc_refs: &[rfc_ref("RFC 7854", "4.8", Must, Sender)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "bgpsec_path_malformed",
        rfc_refs: &[
            rfc_ref("RFC 8205", "3", Must, Receiver),
            rfc_ref("RFC 8205", "3.1", Must, Receiver),
            rfc_ref("RFC 8205", "3.2", Must, Receiver),
            rfc_ref("RFC 8205", "5.2", Must, Receiver),
        ],
        action: RuleAction::Fixed(TreatAsWithdraw),
    },
    ValidationRule {
        code: "bgpsec_path_with_as_path",
        rfc_refs: &[
            rfc_ref("RFC 8205", "3", MustNot, Receiver),
            rfc_ref("RFC 8205", "4.1", MustNot, Receiver),
            rfc_ref("RFC 8205", "5.2", Must, Receiver),
        ],
        action: RuleAction::Fixed(TreatAsWithdraw),
    },
    ValidationRule {
        code: "bgpsec_update_multiple_prefixes",
        rfc_refs: &[
            rfc_ref("RFC 8205", "4.1", Must, Receiver),
            rfc_ref("RFC 8205", "5.2", Must, Receiver),
        ],
        action: RuleAction::Fixed(TreatAsWithdraw),
    },
    ValidationRule {
        code: "bgpsec_prefix_not_in_mp_reach",
        rfc_refs: &[
            rfc_ref("RFC 8205", "4.1", Must, Receiver),
            rfc_ref("RFC 8205", "5.2", Must, Receiver),
        ],
        action: RuleAction::Fixed(TreatAsWithdraw),
    },
    ValidationRule {
        code: "bgpsec_signature_segment_count_mismatch",
        rfc_refs: &[
            rfc_ref("RFC 8205", "3.2", Must, Receiver),
            rfc_ref("RFC 8205", "5.2", Must, Receiver),
        ],
        action: RuleAction::Fixed(TreatAsWithdraw),
    },
    ValidationRule {
        code: "bgpsec_secure_path_unassigned_flags",
        rfc_refs: &[rfc_ref("RFC 8205", "3.1", Must, Sender)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "llgr_without_graceful_restart",
        rfc_refs: &[
            rfc_ref("RFC 9494", "3.1", Must, Sender),
            rfc_ref("RFC 9494", "4.1", Must, Receiver),
            rfc_ref("RFC 9494", "4.5", Must, Receiver),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "invalid_shutdown_communication_subcode",
        rfc_refs: &[rfc_ref("RFC 9003", "2", Must, Sender)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "shutdown_communication_malformed_length",
        rfc_refs: &[
            rfc_ref("RFC 9003", "2", Must, Sender),
            rfc_ref("RFC 9003", "4", Should, Receiver),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "shutdown_communication_invalid_utf8",
        rfc_refs: &[
            rfc_ref("RFC 9003", "2", Must, Receiver),
            rfc_ref("RFC 9003", "4", Should, Receiver),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "unexpected_message_type_data_length",
        rfc_refs: &[rfc_ref("RFC 6608", "4", Must, Sender)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "transport_class_invalid_extended_community",
        rfc_refs: &[
            rfc_ref("RFC 9832", "4.3", Must, Sender),
            rfc_ref("RFC 9832", "7.14", Must, Receiver),
        ],
        action: RuleAction::Fixed(ValidationAction::TreatAsWithdraw),
    },
    ValidationRule {
        code: "flowspec_redirect_to_ipv4_ignored",
        rfc_refs: &[rfc_ref("RFC 10085", "2.1", Must, Receiver)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "flowspec_redirect_to_ipv6_ignored",
        rfc_refs: &[rfc_ref("RFC 10085", "2.1", Must, Receiver)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "classful_transport_prefix_sid_transposition",
        rfc_refs: &[rfc_ref("RFC 9832", "11.3.2.1", MustNot, Sender)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "bmp_stats_invalid_length",
        rfc_refs: &[rfc_ref("RFC 9972", "3.1", Must, Sender)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "bmp_stats_duplicate_global",
        rfc_refs: &[rfc_ref("RFC 9972", "3.1", Must, Sender)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "bmp_stats_duplicate_afi_safi",
        rfc_refs: &[rfc_ref("RFC 9972", "3.1", MustNot, Sender)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "bmp_stats_peer_type_mismatch",
        rfc_refs: &[
            rfc_ref("RFC 9972", "3.1", Must, Sender),
            rfc_ref("RFC 9972", "5", Must, Sender),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "bmp_stats_count_discrepancy",
        rfc_refs: &[rfc_ref("RFC 9972", "5", Should, Receiver)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "bmp_peer_up_invalid_vr_table_name_length",
        rfc_refs: &[
            rfc_ref("RFC 9069", "5.2.1", Must, Sender),
            rfc_ref("RFC 9736", "3.3", Must, Sender),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "bmp_peer_up_invalid_vr_table_name_utf8",
        rfc_refs: &[
            rfc_ref("RFC 9736", "3.3", Must, Sender),
            rfc_ref("RFC 9069", "5.2.1", Must, Sender),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "bmp_local_rib_peer_up_missing_four_octet_as",
        rfc_refs: &[rfc_ref("RFC 9069", "5.2", Must, Sender)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "bmp_local_rib_peer_up_missing_address_family",
        rfc_refs: &[rfc_ref("RFC 9069", "6.1.1", Must, Sender)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "bmp_local_rib_peer_down_invalid_reason",
        rfc_refs: &[rfc_ref("RFC 9069", "5.3", Must, Sender)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "bmp_locally_sourced_route_not_local_rib",
        rfc_refs: &[rfc_ref("RFC 9069", "4.2", Must, Sender)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "route_refresh_orf_invalid_max_len",
        rfc_refs: &[rfc_ref("RFC 5292", "2", Must, Sender)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "route_refresh_orf_malformed",
        rfc_refs: &[
            rfc_ref("RFC 5291", "4", Must, Both),
            rfc_ref("RFC 5292", "2", Must, Both),
        ],
        action: RuleAction::Fixed(ValidationAction::None),
    },
    ValidationRule {
        code: "geo_peer_table_mixed_nan_coordinates",
        rfc_refs: &[rfc_ref("RFC 6397", "4.1", MustNot, Sender)],
        action: RuleAction::Fixed(ValidationAction::None),
    },
];

/// All validation rules with their RFC references, in enum declaration order.
pub fn validation_rules() -> &'static [ValidationRule] {
    &VALIDATION_RULES
}

fn attribute_error_action(attr_type: AttrType) -> ValidationAction {
    match attr_type {
        // RFC 7606 §7.11: malformed MP_REACH_NLRI or MP_UNREACH_NLRI requires
        // AFI/SAFI disable (or session reset if unsupported).
        AttrType::MP_REACHABLE_NLRI | AttrType::MP_UNREACHABLE_NLRI => {
            ValidationAction::AfiSafiDisable
        }
        // RFC 7606 §7.1-7.5, §7.8-7.10, §7.13, §7.14; RFC 6514 §8; RFC 8092 §4;
        // RFC 8205 §5.2; RFC 9012 §13; RFC 9015 §3.2.1; RFC 9234 §4; RFC 10039 §4:
        // treat-as-withdraw.
        AttrType::ORIGIN
        | AttrType::AS_PATH
        | AttrType::NEXT_HOP
        | AttrType::MULTI_EXIT_DISCRIMINATOR
        | AttrType::LOCAL_PREFERENCE
        | AttrType::COMMUNITIES
        | AttrType::ORIGINATOR_ID
        | AttrType::CLUSTER_LIST
        | AttrType::EXTENDED_COMMUNITIES
        | AttrType::IPV6_ADDRESS_SPECIFIC_EXTENDED_COMMUNITIES
        | AttrType::LARGE_COMMUNITIES
        | AttrType::ONLY_TO_CUSTOMER
        | AttrType::BGP_DOMAIN_PATH
        | AttrType::PMSI_TUNNEL
        | AttrType::PE_DISTINGUISHER_LABELS
        | AttrType::TUNNEL_ENCAPSULATION
        | AttrType::TRAFFIC_ENGINEERING
        | AttrType::BGPSEC_PATH
        | AttrType::SFP_ATTRIBUTE
        | AttrType::ATTR_SET => ValidationAction::TreatAsWithdraw,
        // RFC 7606 §7.6 (ATOMIC_AGGREGATE), §7.7 (AGGREGATOR), RFC 6793 §6
        // (AS4_PATH, AS4_AGGREGATOR), RFC 7311 §3.2 (AIGP), RFC 10093 §2.4 (NHC),
        // and other optional attributes: attribute discard.
        _ => ValidationAction::AttributeDiscard,
    }
}

impl BgpValidationWarning {
    /// Stable snake_case identifier for this warning variant.
    pub fn code(&self) -> &'static str {
        self.rule().code
    }

    /// UPDATE Message Error subcode a conformant receiver reports for this
    /// finding (RFC 4271 §6.3, error code 3), when the finding maps to one.
    /// Findings outside §6.3 (header, OPEN, sender-side and non-attribute
    /// findings) return `None`.
    pub fn update_error(&self) -> Option<crate::models::UpdateError> {
        use crate::models::UpdateError::*;
        match self {
            BgpValidationWarning::AttributeFlagsError { .. } => Some(ATTRIBUTE_FLAGS_ERROR),
            BgpValidationWarning::AttributeLengthError { .. } => Some(ATTRIBUTE_LENGTH_ERROR),
            BgpValidationWarning::MissingWellKnownAttribute { .. } => {
                Some(MISSING_WELL_KNOWN_ATTRIBUTE)
            }
            BgpValidationWarning::UnrecognizedWellKnownAttribute { .. } => {
                Some(UNRECOGNIZED_WELL_KNOWN_ATTRIBUTE)
            }
            BgpValidationWarning::InvalidOriginAttribute { .. } => Some(INVALID_ORIGIN_ERROR),
            BgpValidationWarning::InvalidNextHopAttribute { .. } => {
                Some(INVALID_NEXT_HOP_ATTRIBUTE)
            }
            BgpValidationWarning::MalformedAsPath { .. } => Some(MALFORMED_AS_PATH),
            BgpValidationWarning::OptionalAttributeError { .. } => Some(OPTIONAL_ATTRIBUTE_ERROR),
            BgpValidationWarning::DuplicateAttribute { .. }
            | BgpValidationWarning::MalformedAttributeList { .. } => Some(MALFORMED_ATTRIBUTE_LIST),
            BgpValidationWarning::InvalidNetworkField { .. } => Some(INVALID_NETWORK_FIELD),
            _ => None,
        }
    }

    /// Build the UPDATE Message Error NOTIFICATION (error code 3) for this
    /// finding when [`BgpValidationWarning::update_error`] identifies a
    /// subcode (RFC 4271 §6.3). The Data field is empty because findings do
    /// not retain the raw offending attribute bytes.
    pub fn update_notification(&self) -> Option<crate::models::BgpNotificationMessage> {
        self.update_error()
            .map(|error| crate::models::BgpNotificationMessage {
                error: crate::models::BgpError::UpdateError(error),
                data: Vec::new(),
            })
    }

    /// Conformant BGP receiver action implied by this finding (RFC 7606 / RFC 7607 / RFC 9774).
    pub fn action(&self) -> ValidationAction {
        match self {
            BgpValidationWarning::AttributeLengthError { attr_type, .. }
            | BgpValidationWarning::OptionalAttributeError { attr_type, .. }
            | BgpValidationWarning::PartialAttributeError { attr_type, .. } => {
                attribute_error_action(*attr_type)
            }
            // RFC 7606 §3(c) exception: RFC 7311 §3.2 requires an AIGP attribute with the
            // transitive bit set to be treated as malformed and discarded.
            BgpValidationWarning::AttributeFlagsError {
                attr_type: AttrType::AIGP,
                actual_flags,
                ..
            } if (*actual_flags & 0x40) != 0 => ValidationAction::AttributeDiscard,
            // RFC 7606 §3(c) (attribute flags error), §3(e) & §4 (malformed attribute
            // list / length overrun / trailing header fragment), plus well-known
            // attribute and AS_PATH errors: treat-as-withdraw.
            BgpValidationWarning::AttributeFlagsError { .. }
            | BgpValidationWarning::MalformedAttributeList { .. }
            | BgpValidationWarning::MissingWellKnownAttribute { .. }
            | BgpValidationWarning::UnrecognizedWellKnownAttribute { .. }
            | BgpValidationWarning::InvalidOriginAttribute { .. }
            | BgpValidationWarning::InvalidNextHopAttribute { .. }
            | BgpValidationWarning::MalformedAsPath { .. }
            | BgpValidationWarning::AsPathContainsAs0
            | BgpValidationWarning::AsPathContainsAsSet { .. }
            | BgpValidationWarning::AsPathContainsConfedSet { .. } => {
                ValidationAction::TreatAsWithdraw
            }
            BgpValidationWarning::DuplicateAttribute { attr_type } => match attr_type {
                // RFC 7606 §3(g): duplicate MP_REACH_NLRI or MP_UNREACH_NLRI is fatal.
                AttrType::MP_REACHABLE_NLRI | AttrType::MP_UNREACHABLE_NLRI => {
                    ValidationAction::SessionReset
                }
                _ => ValidationAction::AttributeDiscard,
            },
            BgpValidationWarning::As4PathContainsAs0
            | BgpValidationWarning::AggregatorContainsAs0 { .. } => {
                ValidationAction::AttributeDiscard
            }
            BgpValidationWarning::InvalidNetworkField { .. }
            | BgpValidationWarning::InvalidRouteRefreshLength { .. }
            | BgpValidationWarning::OpenMyAsZero
            | BgpValidationWarning::OpenHoldTimeUnacceptable { .. }
            | BgpValidationWarning::OpenUnsupportedVersion { .. }
            | BgpValidationWarning::OpenBgpIdentifierZero
            | BgpValidationWarning::ConflictingRoleCapabilities { .. }
            | BgpValidationWarning::MessageHeaderConnectionNotSynchronized
            | BgpValidationWarning::UnsupportedOptionalParameter { .. }
            | BgpValidationWarning::MalformedCapabilityValue { .. } => {
                ValidationAction::SessionReset
            }
            BgpValidationWarning::MalformedNlri { nlri_type, .. } => match *nlri_type {
                "mp_reach" | "mp_unreach" => ValidationAction::AfiSafiDisable,
                _ => ValidationAction::SessionReset,
            },
            BgpValidationWarning::UnknownRouteRefreshSubtype { .. }
            | BgpValidationWarning::DuplicateRoleCapability { .. }
            | BgpValidationWarning::MpAttributeNotFirst { .. }
            | BgpValidationWarning::MultipleNlriCarriers { .. }
            | BgpValidationWarning::MultipleAddPathCapabilities { .. }
            | BgpValidationWarning::DuplicateCapability { .. }
            | BgpValidationWarning::MultipleCapabilitiesParameters { .. }
            | BgpValidationWarning::MultipleGracefulRestartCapabilities { .. }
            | BgpValidationWarning::MessageHeaderLengthTooLarge { .. }
            | BgpValidationWarning::MessageHeaderLengthMismatch { .. }
            | BgpValidationWarning::NextHopWithMpReach
            | BgpValidationWarning::NextHopWithoutLegacyNlri
            | BgpValidationWarning::BmpMissingRequiredTlv { .. }
            | BgpValidationWarning::BmpRouteMirroringNoTlvs
            | BgpValidationWarning::BmpRouteMirroringErroredPduWithoutBgpMessage
            | BgpValidationWarning::BmpStatsReportEmpty
            | BgpValidationWarning::ReservedAttributeFlags { .. }
            | BgpValidationWarning::TrailingBitsNonZero { .. }
            | BgpValidationWarning::NextHopWithOnlyMpReach
            | BgpValidationWarning::TunnelEncapMalformedEgressEndpoint { .. }
            | BgpValidationWarning::TunnelEncapMalformedSubTlv { .. }
            | BgpValidationWarning::TunnelEncapDuplicateSubTlv { .. }
            | BgpValidationWarning::TunnelEncapDisregardedSubTlv { .. }
            | BgpValidationWarning::FlowSpecNonRecommendedValueLength { .. }
            | BgpValidationWarning::PrefixSidTlvIgnoredForFamily { .. }
            | BgpValidationWarning::PrefixSidDuplicateTlv { .. }
            | BgpValidationWarning::PrefixSidInvalidSidStructure { .. }
            | BgpValidationWarning::PrefixSidIgnoredSidWithArguments { .. } => {
                ValidationAction::None
            }
            BgpValidationWarning::PrefixSidMissingLabelIndex
            | BgpValidationWarning::PrefixSidMalformedTlv { .. } => {
                ValidationAction::AttributeDiscard
            }
            BgpValidationWarning::PrefixSidMalformedSrv6ServiceTlv { .. } => {
                ValidationAction::TreatAsWithdraw
            }
            BgpValidationWarning::BierEncapSubTlvIgnored { .. }
            | BgpValidationWarning::BierEncapSubTlvsIgnored { .. }
            | BgpValidationWarning::BierTlvIgnored { .. }
            | BgpValidationWarning::BierDuplicateNexthopSubTlv { .. }
            | BgpValidationWarning::NhcDuplicateCharacteristic { .. }
            | BgpValidationWarning::NhcCharacteristicsOutOfOrder
            | BgpValidationWarning::NhcNextHopLessNlri { .. }
            | BgpValidationWarning::NhcMalformedCharacteristic { .. }
            | BgpValidationWarning::NhcDuplicateBgpId => ValidationAction::None,
            // RFC 7311 §3.2: an AIGP attribute whose first AIGP TLV is max
            // metric SHOULD be considered malformed and discarded.
            BgpValidationWarning::AigpMaxMetricValue => ValidationAction::AttributeDiscard,
            // RFC 10093 §2.3 / §3.3.1: a next hop that does not match, or a
            // link-local-only next hop without a BGPID, discards the NHC.
            BgpValidationWarning::NhcLinkLocalNextHopWithoutBgpId
            | BgpValidationWarning::NhcNextHopMismatch { .. } => ValidationAction::AttributeDiscard,
            BgpValidationWarning::LlgrWithoutGracefulRestart
            | BgpValidationWarning::InvalidShutdownCommunicationSubcode { .. }
            | BgpValidationWarning::ShutdownCommunicationMalformedLength { .. }
            | BgpValidationWarning::ShutdownCommunicationInvalidUtf8 { .. }
            | BgpValidationWarning::UnexpectedMessageTypeDataLength { .. }
            | BgpValidationWarning::FlowSpecRedirectToIpv4Ignored
            | BgpValidationWarning::FlowSpecRedirectToIpv6Ignored
            | BgpValidationWarning::ClassfulTransportPrefixSidTransposition
            | BgpValidationWarning::BmpStatsInvalidLength { .. }
            | BgpValidationWarning::BmpStatsDuplicateGlobal { .. }
            | BgpValidationWarning::BmpStatsDuplicateAfiSafi { .. }
            | BgpValidationWarning::BmpStatsPeerTypeMismatch { .. }
            | BgpValidationWarning::BmpStatsCountDiscrepancy { .. }
            | BgpValidationWarning::BmpPeerUpInvalidVrTableNameLength { .. }
            | BgpValidationWarning::BmpPeerUpInvalidVrTableNameUtf8 { .. }
            | BgpValidationWarning::BmpLocalRibPeerUpMissingFourOctetAs
            | BgpValidationWarning::BmpLocalRibPeerUpMissingAddressFamily
            | BgpValidationWarning::BmpLocalRibPeerDownInvalidReason { .. }
            | BgpValidationWarning::BmpLocallySourcedRouteNotLocalRib
            | BgpValidationWarning::RouteRefreshOrfInvalidMaxLen { .. }
            | BgpValidationWarning::RouteRefreshOrfMalformed { .. }
            | BgpValidationWarning::As4PathConfedSegmentsDiscarded { .. }
            | BgpValidationWarning::GeoPeerTableMixedNanCoordinates { .. } => {
                ValidationAction::None
            }
            BgpValidationWarning::TransportClassInvalidExtendedCommunity { .. } => {
                ValidationAction::TreatAsWithdraw
            }
            BgpValidationWarning::BierDuplicateSubDomain { .. } => {
                ValidationAction::AttributeDiscard
            }
            // RFC 7606 §7.11: a malformed MP_REACH_NLRI next hop whose length
            // still decodes (an encoding the family does not allow) requires
            // session reset or AFI/SAFI disable; classify as the weaker
            // allowed action, matching the parser's other MP_REACH findings.
            BgpValidationWarning::InvalidMpReachNextHop { .. }
            | BgpValidationWarning::VpnNextHopNonZeroRd { .. }
            | BgpValidationWarning::FlowSpecNextHopLengthNonZero { .. }
            | BgpValidationWarning::MalformedFlowSpecNlri { .. } => {
                ValidationAction::AfiSafiDisable
            }
            // RFC 4271bis §8.4.5.1: a next-hop length that matches no next-hop
            // encoding leaves the NLRI after it unlocatable, so the attribute
            // is malformed and the session reset approach MUST be used.
            BgpValidationWarning::MpReachNextHopLengthMismatch { .. } => {
                ValidationAction::SessionReset
            }
            BgpValidationWarning::TunnelEncapMalformedAttribute { .. }
            | BgpValidationWarning::TunnelEncapMalformedTlv { .. }
            | BgpValidationWarning::TunnelEncapNoValidTlvs { .. } => {
                ValidationAction::TreatAsWithdraw
            }
            // RFC 8205 §5.2: syntactical or protocol errors in the BGPsec_PATH
            // attribute, and the BGPsec UPDATE rules whose violation makes the
            // attribute invalid (AS_PATH coexistence, single-prefix, MP_REACH
            // carriage, one Signature Segment per Secure_Path Segment), are
            // handled with treat-as-withdraw.
            BgpValidationWarning::BgpsecPathMalformed { .. }
            | BgpValidationWarning::BgpsecPathWithAsPath
            | BgpValidationWarning::BgpsecUpdateMultiplePrefixes { .. }
            | BgpValidationWarning::BgpsecPrefixNotInMpReach
            | BgpValidationWarning::BgpsecSignatureSegmentCountMismatch { .. } => {
                ValidationAction::TreatAsWithdraw
            }
            // RFC 8205 §3.1: the sender MUST zero the unassigned Flags bits and
            // the receiver ignores them; sender-side finding only.
            BgpValidationWarning::BgpsecSecurePathUnassignedFlags { .. } => ValidationAction::None,
        }
    }

    /// Static RFC metadata for this finding.
    pub fn rule(&self) -> &'static ValidationRule {
        let id = match self {
            BgpValidationWarning::AttributeFlagsError { .. } => RuleId::AttributeFlagsError,
            BgpValidationWarning::AttributeLengthError { .. } => RuleId::AttributeLengthError,
            BgpValidationWarning::MissingWellKnownAttribute { .. } => {
                RuleId::MissingWellKnownAttribute
            }
            BgpValidationWarning::UnrecognizedWellKnownAttribute { .. } => {
                RuleId::UnrecognizedWellKnownAttribute
            }
            BgpValidationWarning::InvalidOriginAttribute { .. } => RuleId::InvalidOriginAttribute,
            BgpValidationWarning::InvalidNextHopAttribute { .. } => RuleId::InvalidNextHopAttribute,
            BgpValidationWarning::MalformedAsPath { .. } => RuleId::MalformedAsPath,
            BgpValidationWarning::OptionalAttributeError { .. } => RuleId::OptionalAttributeError,
            BgpValidationWarning::DuplicateAttribute { .. } => RuleId::DuplicateAttribute,
            BgpValidationWarning::InvalidNetworkField { .. } => RuleId::InvalidNetworkField,
            BgpValidationWarning::MalformedAttributeList { .. } => RuleId::MalformedAttributeList,
            BgpValidationWarning::PartialAttributeError { .. } => RuleId::PartialAttributeError,
            BgpValidationWarning::MalformedNlri { .. } => RuleId::MalformedNlri,
            BgpValidationWarning::UnknownRouteRefreshSubtype { .. } => {
                RuleId::UnknownRouteRefreshSubtype
            }
            BgpValidationWarning::InvalidRouteRefreshLength { .. } => {
                RuleId::InvalidRouteRefreshLength
            }
            BgpValidationWarning::OpenMyAsZero => RuleId::OpenMyAsZero,
            BgpValidationWarning::OpenHoldTimeUnacceptable { .. } => {
                RuleId::OpenHoldTimeUnacceptable
            }
            BgpValidationWarning::OpenUnsupportedVersion { .. } => RuleId::OpenUnsupportedVersion,
            BgpValidationWarning::OpenBgpIdentifierZero => RuleId::OpenBgpIdentifierZero,
            BgpValidationWarning::AsPathContainsAs0 => RuleId::AsPathContainsAs0,
            BgpValidationWarning::As4PathContainsAs0 => RuleId::As4PathContainsAs0,
            BgpValidationWarning::AggregatorContainsAs0 { .. } => RuleId::AggregatorContainsAs0,
            BgpValidationWarning::AsPathContainsAsSet { .. } => RuleId::AsPathContainsAsSet,
            BgpValidationWarning::AsPathContainsConfedSet { .. } => RuleId::AsPathContainsConfedSet,
            BgpValidationWarning::MpAttributeNotFirst { .. } => RuleId::MpAttributeNotFirst,
            BgpValidationWarning::MultipleNlriCarriers { .. } => RuleId::MultipleNlriCarriers,
            BgpValidationWarning::MultipleAddPathCapabilities { .. } => {
                RuleId::MultipleAddPathCapabilities
            }
            BgpValidationWarning::ReservedAttributeFlags { .. } => RuleId::ReservedAttributeFlags,
            BgpValidationWarning::TrailingBitsNonZero { .. } => RuleId::TrailingBitsNonZero,
            BgpValidationWarning::DuplicateRoleCapability { .. } => RuleId::DuplicateRoleCapability,
            BgpValidationWarning::ConflictingRoleCapabilities { .. } => {
                RuleId::ConflictingRoleCapabilities
            }
            BgpValidationWarning::NextHopWithOnlyMpReach => RuleId::NextHopWithOnlyMpReach,
            BgpValidationWarning::InvalidMpReachNextHop { .. } => RuleId::InvalidMpReachNextHop,
            BgpValidationWarning::MpReachNextHopLengthMismatch { .. } => {
                RuleId::MpReachNextHopLengthMismatch
            }
            BgpValidationWarning::VpnNextHopNonZeroRd { .. } => RuleId::VpnNextHopNonZeroRd,
            BgpValidationWarning::TunnelEncapMalformedAttribute { .. } => {
                RuleId::TunnelEncapMalformedAttribute
            }
            BgpValidationWarning::TunnelEncapMalformedTlv { .. } => RuleId::TunnelEncapMalformedTlv,
            BgpValidationWarning::TunnelEncapNoValidTlvs { .. } => RuleId::TunnelEncapNoValidTlvs,
            BgpValidationWarning::TunnelEncapMalformedEgressEndpoint { .. } => {
                RuleId::TunnelEncapMalformedEgressEndpoint
            }
            BgpValidationWarning::TunnelEncapMalformedSubTlv { .. } => {
                RuleId::TunnelEncapMalformedSubTlv
            }
            BgpValidationWarning::TunnelEncapDuplicateSubTlv { .. } => {
                RuleId::TunnelEncapDuplicateSubTlv
            }
            BgpValidationWarning::TunnelEncapDisregardedSubTlv { .. } => {
                RuleId::TunnelEncapDisregardedSubTlv
            }
            BgpValidationWarning::FlowSpecNextHopLengthNonZero { .. } => {
                RuleId::FlowSpecNextHopLengthNonZero
            }
            BgpValidationWarning::MalformedFlowSpecNlri { .. } => RuleId::MalformedFlowSpecNlri,
            BgpValidationWarning::FlowSpecNonRecommendedValueLength { .. } => {
                RuleId::FlowSpecNonRecommendedValueLength
            }
            BgpValidationWarning::PrefixSidMissingLabelIndex => RuleId::PrefixSidMissingLabelIndex,
            BgpValidationWarning::PrefixSidMalformedTlv { .. } => RuleId::PrefixSidMalformedTlv,
            BgpValidationWarning::PrefixSidTlvIgnoredForFamily { .. } => {
                RuleId::PrefixSidTlvIgnoredForFamily
            }
            BgpValidationWarning::PrefixSidDuplicateTlv { .. } => RuleId::PrefixSidDuplicateTlv,
            BgpValidationWarning::PrefixSidMalformedSrv6ServiceTlv { .. } => {
                RuleId::PrefixSidMalformedSrv6ServiceTlv
            }
            BgpValidationWarning::PrefixSidInvalidSidStructure { .. } => {
                RuleId::PrefixSidInvalidSidStructure
            }
            BgpValidationWarning::PrefixSidIgnoredSidWithArguments { .. } => {
                RuleId::PrefixSidIgnoredSidWithArguments
            }
            BgpValidationWarning::BierDuplicateSubDomain { .. } => RuleId::BierDuplicateSubDomain,
            BgpValidationWarning::BierEncapSubTlvIgnored { .. } => RuleId::BierEncapSubTlvIgnored,
            BgpValidationWarning::BierEncapSubTlvsIgnored { .. } => RuleId::BierEncapSubTlvsIgnored,
            BgpValidationWarning::BierTlvIgnored { .. } => RuleId::BierTlvIgnored,
            BgpValidationWarning::BierDuplicateNexthopSubTlv { .. } => {
                RuleId::BierDuplicateNexthopSubTlv
            }
            BgpValidationWarning::AigpMaxMetricValue => RuleId::AigpMaxMetricValue,
            BgpValidationWarning::NhcDuplicateCharacteristic { .. } => {
                RuleId::NhcDuplicateCharacteristic
            }
            BgpValidationWarning::NhcCharacteristicsOutOfOrder => {
                RuleId::NhcCharacteristicsOutOfOrder
            }
            BgpValidationWarning::NhcNextHopLessNlri { .. } => RuleId::NhcNextHopLessNlri,
            BgpValidationWarning::NhcLinkLocalNextHopWithoutBgpId => {
                RuleId::NhcLinkLocalNextHopWithoutBgpId
            }
            BgpValidationWarning::NhcNextHopMismatch { .. } => RuleId::NhcNextHopMismatch,
            BgpValidationWarning::NhcMalformedCharacteristic { .. } => {
                RuleId::NhcMalformedCharacteristic
            }
            BgpValidationWarning::NhcDuplicateBgpId => RuleId::NhcDuplicateBgpId,
            BgpValidationWarning::MessageHeaderConnectionNotSynchronized => {
                RuleId::MessageHeaderConnectionNotSynchronized
            }
            BgpValidationWarning::MessageHeaderLengthTooLarge { .. } => {
                RuleId::MessageHeaderLengthTooLarge
            }
            BgpValidationWarning::MessageHeaderLengthMismatch { .. } => {
                RuleId::MessageHeaderLengthMismatch
            }
            BgpValidationWarning::DuplicateCapability { .. } => RuleId::DuplicateCapability,
            BgpValidationWarning::MultipleCapabilitiesParameters { .. } => {
                RuleId::MultipleCapabilitiesParameters
            }
            BgpValidationWarning::MultipleGracefulRestartCapabilities { .. } => {
                RuleId::MultipleGracefulRestartCapabilities
            }
            BgpValidationWarning::UnsupportedOptionalParameter { .. } => {
                RuleId::UnsupportedOptionalParameter
            }
            BgpValidationWarning::MalformedCapabilityValue { .. } => {
                RuleId::MalformedCapabilityValue
            }
            BgpValidationWarning::As4PathConfedSegmentsDiscarded { .. } => {
                RuleId::As4PathConfedSegmentsDiscarded
            }
            BgpValidationWarning::NextHopWithMpReach => RuleId::NextHopWithMpReach,
            BgpValidationWarning::NextHopWithoutLegacyNlri => RuleId::NextHopWithoutLegacyNlri,
            BgpValidationWarning::BmpMissingRequiredTlv { .. } => RuleId::BmpMissingRequiredTlv,
            BgpValidationWarning::BmpRouteMirroringNoTlvs => RuleId::BmpRouteMirroringNoTlvs,
            BgpValidationWarning::BmpRouteMirroringErroredPduWithoutBgpMessage => {
                RuleId::BmpRouteMirroringErroredPduWithoutBgpMessage
            }
            BgpValidationWarning::BmpStatsReportEmpty => RuleId::BmpStatsReportEmpty,
            BgpValidationWarning::BgpsecPathMalformed { .. } => RuleId::BgpsecPathMalformed,
            BgpValidationWarning::BgpsecPathWithAsPath => RuleId::BgpsecPathWithAsPath,
            BgpValidationWarning::BgpsecUpdateMultiplePrefixes { .. } => {
                RuleId::BgpsecUpdateMultiplePrefixes
            }
            BgpValidationWarning::BgpsecPrefixNotInMpReach => RuleId::BgpsecPrefixNotInMpReach,
            BgpValidationWarning::BgpsecSignatureSegmentCountMismatch { .. } => {
                RuleId::BgpsecSignatureSegmentCountMismatch
            }
            BgpValidationWarning::BgpsecSecurePathUnassignedFlags { .. } => {
                RuleId::BgpsecSecurePathUnassignedFlags
            }
            BgpValidationWarning::LlgrWithoutGracefulRestart => RuleId::LlgrWithoutGracefulRestart,
            BgpValidationWarning::InvalidShutdownCommunicationSubcode { .. } => {
                RuleId::InvalidShutdownCommunicationSubcode
            }
            BgpValidationWarning::ShutdownCommunicationMalformedLength { .. } => {
                RuleId::ShutdownCommunicationMalformedLength
            }
            BgpValidationWarning::ShutdownCommunicationInvalidUtf8 { .. } => {
                RuleId::ShutdownCommunicationInvalidUtf8
            }
            BgpValidationWarning::UnexpectedMessageTypeDataLength { .. } => {
                RuleId::UnexpectedMessageTypeDataLength
            }
            BgpValidationWarning::TransportClassInvalidExtendedCommunity { .. } => {
                RuleId::TransportClassInvalidExtendedCommunity
            }
            BgpValidationWarning::FlowSpecRedirectToIpv4Ignored => {
                RuleId::FlowSpecRedirectToIpv4Ignored
            }
            BgpValidationWarning::FlowSpecRedirectToIpv6Ignored => {
                RuleId::FlowSpecRedirectToIpv6Ignored
            }
            BgpValidationWarning::ClassfulTransportPrefixSidTransposition => {
                RuleId::ClassfulTransportPrefixSidTransposition
            }
            BgpValidationWarning::BmpStatsInvalidLength { .. } => RuleId::BmpStatsInvalidLength,
            BgpValidationWarning::BmpStatsDuplicateGlobal { .. } => RuleId::BmpStatsDuplicateGlobal,
            BgpValidationWarning::BmpStatsDuplicateAfiSafi { .. } => {
                RuleId::BmpStatsDuplicateAfiSafi
            }
            BgpValidationWarning::BmpStatsPeerTypeMismatch { .. } => {
                RuleId::BmpStatsPeerTypeMismatch
            }
            BgpValidationWarning::BmpStatsCountDiscrepancy { .. } => {
                RuleId::BmpStatsCountDiscrepancy
            }
            BgpValidationWarning::BmpPeerUpInvalidVrTableNameLength { .. } => {
                RuleId::BmpPeerUpInvalidVrTableNameLength
            }
            BgpValidationWarning::BmpPeerUpInvalidVrTableNameUtf8 { .. } => {
                RuleId::BmpPeerUpInvalidVrTableNameUtf8
            }
            BgpValidationWarning::BmpLocalRibPeerUpMissingFourOctetAs => {
                RuleId::BmpLocalRibPeerUpMissingFourOctetAs
            }
            BgpValidationWarning::BmpLocalRibPeerUpMissingAddressFamily => {
                RuleId::BmpLocalRibPeerUpMissingAddressFamily
            }
            BgpValidationWarning::BmpLocalRibPeerDownInvalidReason { .. } => {
                RuleId::BmpLocalRibPeerDownInvalidReason
            }
            BgpValidationWarning::BmpLocallySourcedRouteNotLocalRib => {
                RuleId::BmpLocallySourcedRouteNotLocalRib
            }
            BgpValidationWarning::RouteRefreshOrfInvalidMaxLen { .. } => {
                RuleId::RouteRefreshOrfInvalidMaxLen
            }
            BgpValidationWarning::RouteRefreshOrfMalformed { .. } => {
                RuleId::RouteRefreshOrfMalformed
            }
            BgpValidationWarning::GeoPeerTableMixedNanCoordinates { .. } => {
                RuleId::GeoPeerTableMixedNanCoordinates
            }
        };
        &VALIDATION_RULES[id as usize]
    }
}

impl Display for BgpValidationWarning {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            BgpValidationWarning::AttributeFlagsError { attr_type, expected_flags, actual_flags } => {
                write!(f, "Attribute flags error for {attr_type:?}: expected 0x{expected_flags:02x}, got 0x{actual_flags:02x}")
            }
            BgpValidationWarning::AttributeLengthError { attr_type, expected_length, actual_length } => {
                match expected_length {
                    Some(expected) => write!(f, "Attribute length error for {attr_type:?}: expected {expected}, got {actual_length}"),
                    None => write!(f, "Attribute length error for {attr_type:?}: invalid length {actual_length}"),
                }
            }
            BgpValidationWarning::MissingWellKnownAttribute { attr_type } => {
                write!(f, "Missing well-known mandatory attribute: {attr_type:?}")
            }
            BgpValidationWarning::UnrecognizedWellKnownAttribute { attr_type_code } => {
                write!(f, "Unrecognized well-known attribute: type code {attr_type_code}")
            }
            BgpValidationWarning::InvalidOriginAttribute { value } => {
                write!(f, "Invalid origin attribute value: {value}")
            }
            BgpValidationWarning::InvalidNextHopAttribute { reason } => {
                write!(f, "Invalid next hop attribute: {reason}")
            }
            BgpValidationWarning::MalformedAsPath { reason } => {
                write!(f, "Malformed AS_PATH: {reason}")
            }
            BgpValidationWarning::OptionalAttributeError { attr_type, reason } => {
                write!(f, "Optional attribute error for {attr_type:?}: {reason}")
            }
            BgpValidationWarning::DuplicateAttribute { attr_type } => {
                write!(f, "Duplicate attribute: {attr_type:?}")
            }
            BgpValidationWarning::InvalidNetworkField { reason } => {
                write!(f, "Invalid network field: {reason}")
            }
            BgpValidationWarning::MalformedAttributeList { reason } => {
                write!(f, "Malformed attribute list: {reason}")
            }
            BgpValidationWarning::PartialAttributeError { attr_type, reason } => {
                write!(f, "Partial attribute error for {attr_type:?}: {reason}")
            }
            BgpValidationWarning::MalformedNlri { nlri_type, reason, .. } => {
                write!(f, "Malformed NLRI ({nlri_type}): {reason}")
            }
            BgpValidationWarning::UnknownRouteRefreshSubtype { subtype } => {
                write!(f, "Unknown ROUTE-REFRESH message subtype: {subtype}")
            }
            BgpValidationWarning::InvalidRouteRefreshLength { subtype, length } => {
                write!(f, "Invalid ROUTE-REFRESH message length for subtype {subtype}: body is {length} bytes, expected 4")
            }
            BgpValidationWarning::OpenMyAsZero => {
                write!(f, "OPEN My AS field is reserved AS 0 (RFC 7607)")
            }
            BgpValidationWarning::OpenHoldTimeUnacceptable { hold_time } => {
                write!(
                    f,
                    "OPEN Hold Time is {hold_time} (RFC 4271: Unacceptable Hold Time)"
                )
            }
            BgpValidationWarning::OpenUnsupportedVersion { version } => {
                write!(
                    f,
                    "OPEN version is {version}, expected 4 (RFC 4271: Unsupported Version Number)"
                )
            }
            BgpValidationWarning::OpenBgpIdentifierZero => {
                write!(
                    f,
                    "OPEN BGP Identifier is zero (RFC 4271: Bad BGP Identifier)"
                )
            }
            BgpValidationWarning::AsPathContainsAs0 => {
                write!(f, "AS_PATH contains reserved AS 0 (RFC 7607)")
            }
            BgpValidationWarning::As4PathContainsAs0 => {
                write!(f, "AS4_PATH contains reserved AS 0 (RFC 7607)")
            }
            BgpValidationWarning::AggregatorContainsAs0 { attr_type } => {
                write!(f, "{attr_type:?} contains reserved AS 0 (RFC 7607)")
            }
            BgpValidationWarning::AsPathContainsAsSet { attr_type } => {
                write!(f, "{attr_type:?} contains deprecated AS_SET segment (RFC 9774)")
            }
            BgpValidationWarning::AsPathContainsConfedSet { attr_type } => {
                write!(f, "{attr_type:?} contains deprecated AS_CONFED_SET segment (RFC 9774)")
            }
            BgpValidationWarning::MpAttributeNotFirst { attr_type } => {
                write!(f, "{attr_type:?} is not the first path attribute")
            }
            BgpValidationWarning::MultipleNlriCarriers { carrier_count } => {
                write!(f, "UPDATE carries {carrier_count} NLRI carriers (expected at most 1)")
            }
            BgpValidationWarning::MultipleAddPathCapabilities { capability_count } => {
                write!(
                    f,
                    "OPEN carries {capability_count} ADD-PATH capability instances (RFC 7911 requires a single instance)"
                )
            }
            BgpValidationWarning::ReservedAttributeFlags { attr_type, flags } => {
                write!(f, "Reserved low attribute flag bits set for {attr_type:?}: flags 0x{flags:02x}")
            }
            BgpValidationWarning::TrailingBitsNonZero {
                nlri_type,
                affected_prefixes,
                ..
            } => {
                write!(
                    f,
                    "Non-zero trailing bits after prefix length in {affected_prefixes} {nlri_type} prefix(es)"
                )
            }
            BgpValidationWarning::DuplicateRoleCapability { role } => {
                write!(
                    f,
                    "Duplicate BGP Role capability with the same value: role {role}"
                )
            }
            BgpValidationWarning::ConflictingRoleCapabilities { roles } => {
                write!(
                    f,
                    "Multiple BGP Role capabilities with differing values: {roles:?}"
                )
            }
            BgpValidationWarning::NextHopWithOnlyMpReach => {
                write!(
                    f,
                    "NEXT_HOP attribute present in UPDATE whose only NLRI is in MP_REACH_NLRI (RFC 4760 §3)"
                )
            }
            BgpValidationWarning::InvalidMpReachNextHop {
                afi,
                safi,
                next_hop_length,
            } => {
                write!(
                    f,
                    "Invalid MP_REACH_NLRI next hop length {next_hop_length} for AFI {afi:?}/SAFI {safi:?} (RFC 8950 §3)"
                )
            }
            BgpValidationWarning::MpReachNextHopLengthMismatch {
                afi,
                safi,
                next_hop_length,
            } => {
                write!(
                    f,
                    "Inconsistent MP_REACH_NLRI next hop length {next_hop_length} for AFI {afi:?}/SAFI {safi:?}; the NLRI cannot be located (RFC 4271bis §8.4.5.1)"
                )
            }
            BgpValidationWarning::VpnNextHopNonZeroRd {
                afi,
                safi,
                link_local,
            } => {
                let scope = if *link_local { " (link-local)" } else { "" };
                write!(
                    f,
                    "Non-zero Route Distinguisher in VPN-IPv6 next hop{scope} for AFI {afi:?}/SAFI {safi:?} (RFC 8950 §3)"
                )
            }
            BgpValidationWarning::TunnelEncapMalformedAttribute { reason } => {
                write!(
                    f,
                    "Malformed Tunnel Encapsulation attribute: {reason} (RFC 9012 §13)"
                )
            }
            BgpValidationWarning::TunnelEncapMalformedTlv {
                tunnel_type,
                reason,
            } => {
                write!(
                    f,
                    "Malformed Tunnel TLV type {tunnel_type}: {reason} (RFC 9012 §13)"
                )
            }
            BgpValidationWarning::TunnelEncapNoValidTlvs { reason } => {
                write!(
                    f,
                    "Tunnel Encapsulation attribute has no valid TLVs: {reason} (RFC 9012 §13)"
                )
            }
            BgpValidationWarning::TunnelEncapMalformedEgressEndpoint {
                tunnel_type,
                reason,
            } => {
                write!(
                    f,
                    "Malformed Tunnel Egress Endpoint for tunnel type {tunnel_type}: {reason} (RFC 9012 §3.1, §13)"
                )
            }
            BgpValidationWarning::TunnelEncapMalformedSubTlv {
                tunnel_type,
                sub_tlv_type,
                reason,
            } => {
                write!(
                    f,
                    "Malformed Tunnel sub-TLV {sub_tlv_type} for tunnel type {tunnel_type}: {reason} (RFC 9012 §13)"
                )
            }
            BgpValidationWarning::TunnelEncapDuplicateSubTlv {
                tunnel_type,
                sub_tlv_type,
            } => {
                write!(
                    f,
                    "Duplicate Tunnel sub-TLV {sub_tlv_type} in tunnel type {tunnel_type} (RFC 9012 §13)"
                )
            }
            BgpValidationWarning::TunnelEncapDisregardedSubTlv {
                tunnel_type,
                sub_tlv_type,
                reason,
            } => {
                write!(
                    f,
                    "Tunnel sub-TLV {sub_tlv_type} disregarded for tunnel type {tunnel_type}: {reason} (RFC 9012 §13)"
                )
            }
           BgpValidationWarning::FlowSpecNextHopLengthNonZero {
                afi,
                safi,
                next_hop_length,
            } => write!(
                f,
                "MP_REACH_NLRI next hop length {next_hop_length} is not 0 for Flow-Spec AFI {afi:?}/SAFI {safi:?} (RFC 8955 §4)"
            ),
            BgpValidationWarning::MalformedFlowSpecNlri {
                afi,
                safi,
                nlri_type,
                reason,
            } => write!(
                f,
                "Malformed Flow-Spec NLRI ({nlri_type}) for AFI {afi:?}/SAFI {safi:?}: {reason}"
            ),
            BgpValidationWarning::FlowSpecNonRecommendedValueLength {
                afi,
                safi,
                component_type,
                value_length,
            } => write!(
                f,
                "Flow-Spec component type {component_type} uses a {value_length}-octet value length that the RFC does not recommend (AFI {afi:?}/SAFI {safi:?})"
            ),
            BgpValidationWarning::PrefixSidMissingLabelIndex => {
                write!(
                    f,
                    "BGP Prefix-SID attribute on IPv4/IPv6 Labeled Unicast lacks a Label-Index TLV (RFC 8669 §3.1, §4.1, §6)"
                )
            }
            BgpValidationWarning::PrefixSidMalformedTlv { tlv_type, reason } => {
                write!(
                    f,
                    "Malformed BGP Prefix-SID TLV type {tlv_type}: {reason} (RFC 8669 §6)"
                )
            }
            BgpValidationWarning::PrefixSidTlvIgnoredForFamily {
                tlv_type,
                afi,
                safi,
            } => {
                write!(
                    f,
                    "BGP Prefix-SID TLV type {tlv_type} ignored for AFI {afi}/SAFI {safi} (RFC 8669 §3.1, §3.2)"
                )
            }
            BgpValidationWarning::PrefixSidDuplicateTlv { tlv_type } => {
                write!(
                    f,
                    "Duplicate BGP Prefix-SID TLV type {tlv_type}; only the first occurrence is used (RFC 8669 §6, RFC 9252 §7)"
                )
            }
            BgpValidationWarning::PrefixSidMalformedSrv6ServiceTlv { tlv_type, reason } => {
                write!(
                    f,
                    "Malformed SRv6 Service TLV type {tlv_type}: {reason} (RFC 9252 §7)"
                )
            }
            BgpValidationWarning::PrefixSidInvalidSidStructure { reason } => {
                write!(
                    f,
                    "Invalid SRv6 SID Structure: {reason} (RFC 9252 §3.2.1, §7)"
                )
            }
            BgpValidationWarning::PrefixSidIgnoredSidWithArguments {
                endpoint_behavior,
                argument_length,
            } => {
                write!(
                    f,
                    "SRv6 SID ignored: unknown Endpoint Behavior 0x{endpoint_behavior:04x} with non-zero Argument Length {argument_length} (RFC 9252 §3.2.1)"
                )
            }
            BgpValidationWarning::BierDuplicateSubDomain { sub_domain } => write!(
                f,
                "Duplicate BIER TLV for sub-domain {sub_domain}; the entire BIER attribute is ignored (RFC 9793 §3)"
            ),
            BgpValidationWarning::BierEncapSubTlvIgnored {
                sub_domain,
                sub_tlv_type,
                reason,
            } => write!(
                f,
                "BIER Encapsulation sub-TLV type {sub_tlv_type} for sub-domain {sub_domain} ignored: {reason} (RFC 9793 §3.1, §3.2)"
            ),
            BgpValidationWarning::BierEncapSubTlvsIgnored {
                sub_domain,
                sub_tlv_type,
                reason,
            } => match sub_domain {
                Some(sub_domain) => write!(
                    f,
                    "All BIER Encapsulation sub-TLVs of type {sub_tlv_type} in the BIER TLV for sub-domain {sub_domain} ignored: {reason} (RFC 9793 §3.1, §3.2)"
                ),
                None => write!(
                    f,
                    "All BIER Encapsulation sub-TLVs of type {sub_tlv_type} advertised by the BFR ignored: {reason} (RFC 9793 §3.1, §3.2)"
                ),
            },
            BgpValidationWarning::BierTlvIgnored {
                sub_domain,
                reason,
            } => write!(
                f,
                "BIER TLV for sub-domain {sub_domain} ignored: {reason} (RFC 9793 §3.2)"
            ),
            BgpValidationWarning::BierDuplicateNexthopSubTlv { sub_domain } => write!(
                f,
                "Duplicate BIER Nexthop sub-TLV in sub-domain {sub_domain} (RFC 9793 §3.3)"
            ),
            BgpValidationWarning::AigpMaxMetricValue => write!(
                f,
                "AIGP TLV carries the maximum accumulated metric value 0xffffffffffffffff (RFC 7311 §3.2)"
            ),
            BgpValidationWarning::NhcDuplicateCharacteristic { code } => write!(
                f,
                "Duplicate identical NHC characteristic TLV with code {code} (RFC 10093 §2.1)"
            ),
            BgpValidationWarning::NhcCharacteristicsOutOfOrder => write!(
                f,
                "NHC characteristic TLVs are not in increasing Characteristic Code order (RFC 10093 §2.1)"
            ),
            BgpValidationWarning::NhcNextHopLessNlri { afi, safi } => write!(
                f,
                "NHC accompanies an NLRI format with no next hop (AFI {afi}, SAFI {safi}) (RFC 10093 §2.2)"
            ),
            BgpValidationWarning::NhcLinkLocalNextHopWithoutBgpId => write!(
                f,
                "NHC next hop is link-local only and no BGPID characteristic is present (RFC 10093 §2.2.1, §3.3.1)"
            ),
            BgpValidationWarning::NhcNextHopMismatch {
                update_next_hop,
                nhc_next_hop,
            } => write!(
                f,
                "NHC next hop {nhc_next_hop:02x?} does not match the UPDATE next hop {update_next_hop:02x?} (RFC 10093 §2.3)"
            ),
            BgpValidationWarning::NhcMalformedCharacteristic { code, reason } => write!(
                f,
                "Malformed NHC characteristic TLV with code {code} ignored and removed: {reason} (RFC 10093 §2.4, §3.4)"
            ),
            BgpValidationWarning::NhcDuplicateBgpId => write!(
                f,
                "More than one NHC BGPID characteristic; instances beyond the first disregarded (RFC 10093 §3.4)"
            ),
            BgpValidationWarning::MessageHeaderConnectionNotSynchronized => write!(
                f,
                "BGP message marker is not all 0xFF (RFC 4271 §6.1: Connection Not Synchronized)"
            ),
            BgpValidationWarning::MessageHeaderLengthTooLarge { length } => write!(
                f,
                "BGP message length {length} exceeds the 4096-octet limit (RFC 4271 §4.1)"
            ),
            BgpValidationWarning::MessageHeaderLengthMismatch { declared, actual } => write!(
                f,
                "BGP message length {declared} does not match the {actual} octet(s) present (RFC 4271 §4.1)"
            ),
            BgpValidationWarning::DuplicateCapability { capability_code } => write!(
                f,
                "Duplicate identical OPEN capability with code {capability_code} (RFC 4271bis §5.2.2.1)"
            ),
            BgpValidationWarning::MultipleCapabilitiesParameters { parameter_count } => write!(
                f,
                "OPEN carries {parameter_count} Capabilities optional parameters (RFC 4271bis §5.2.2.1 permits one)"
            ),
            BgpValidationWarning::MultipleGracefulRestartCapabilities { capability_count } => write!(
                f,
                "OPEN carries {capability_count} Graceful Restart capability instances (RFC 4724 §3 permits one)"
            ),
            BgpValidationWarning::UnsupportedOptionalParameter { parameter_type } => write!(
                f,
                "OPEN carries unrecognized optional parameter type {parameter_type} (RFC 4271 §6.2: Unsupported Optional Parameters)"
            ),
            BgpValidationWarning::MalformedCapabilityValue { capability_code } => write!(
                f,
                "OPEN capability {capability_code} has a malformed value (RFC 4271 §6.2: OPEN Message Error / Unspecific)"
            ),
            BgpValidationWarning::As4PathConfedSegmentsDiscarded { removed } => write!(
                f,
                "Removed {removed} AS_CONFED_SEQUENCE/AS_CONFED_SET segment(s) from AS4_PATH (RFC 6793 §6)"
            ),
            BgpValidationWarning::NextHopWithMpReach => write!(
                f,
                "NEXT_HOP attribute present next to MP_REACH_NLRI and classic NLRI (RFC 4271bis §7.1.1)"
            ),
            BgpValidationWarning::NextHopWithoutLegacyNlri => write!(
                f,
                "NEXT_HOP attribute present without legacy IPv4 NLRI or MP_REACH_NLRI (RFC 4271bis §13.3.3)"
            ),
            BgpValidationWarning::BmpMissingRequiredTlv { message, tlv_type } => write!(
                f,
                "BMP {message} message is missing required TLV type {tlv_type} (RFC 7854)"
            ),
            BgpValidationWarning::BmpRouteMirroringNoTlvs => write!(
                f,
                "BMP Route Mirroring message carries no TLV (RFC 7854 §4.7)"
            ),
            BgpValidationWarning::BmpRouteMirroringErroredPduWithoutBgpMessage => write!(
                f,
                "BMP Route Mirroring message carries an Errored PDU Information TLV without a BGP Message TLV (RFC 7854 §4.7)"
            ),
            BgpValidationWarning::BmpStatsReportEmpty => write!(
                f,
                "BMP Statistics Report carries zero statistics (RFC 7854 §4.8)"
            ),
            BgpValidationWarning::BgpsecPathMalformed { reason } => {
                write!(f, "Malformed BGPsec_PATH attribute: {reason}")
            }
            BgpValidationWarning::BgpsecPathWithAsPath => write!(
                f,
                "BGPsec_PATH and AS_PATH are mutually exclusive in an UPDATE (RFC 8205 §3/§4.1)"
            ),
            BgpValidationWarning::BgpsecUpdateMultiplePrefixes { prefix_count } => write!(
                f,
                "BGPsec UPDATE advertises {prefix_count} prefixes; a BGPsec UPDATE must advertise a route to only a single prefix (RFC 8205 §4.1)"
            ),
            BgpValidationWarning::BgpsecPrefixNotInMpReach => write!(
                f,
                "BGPsec UPDATE carries classic NLRI; the prefix of a BGPsec UPDATE must be encoded in MP_REACH_NLRI (RFC 8205 §4.1)"
            ),
            BgpValidationWarning::BgpsecSignatureSegmentCountMismatch {
                algorithm_suite,
                secure_path_segments,
                signature_segments,
            } => write!(
                f,
                "BGPsec Signature_Block (algorithm suite {algorithm_suite}) carries {signature_segments} Signature Segment(s) for {secure_path_segments} Secure_Path Segment(s) (RFC 8205 §3.2/§5.2)"
            ),
            BgpValidationWarning::BgpsecSecurePathUnassignedFlags { flags } => write!(
                f,
                "BGPsec Secure_Path Segment Flags 0x{flags:02x} has unassigned bits set; the sender must set them to zero and the receiver ignores them (RFC 8205 §3.1)"
            ),
            BgpValidationWarning::LlgrWithoutGracefulRestart => write!(
                f,
                "OPEN carries a Long-Lived Graceful Restart capability without a Graceful Restart capability; the LLGR capability is disregarded (RFC 9494 §3.1, §4.1, §4.5)"
            ),
            BgpValidationWarning::InvalidShutdownCommunicationSubcode { subcode } => write!(
                f,
                "Cease NOTIFICATION subcode {subcode} carries Data but a Shutdown Communication is only defined for subcodes 2 and 4 (RFC 9003 §2)"
            ),
            BgpValidationWarning::ShutdownCommunicationMalformedLength { declared, actual } => {
                write!(
                    f,
                    "Shutdown Communication Length octet is {declared} but {actual} octet(s) follow (RFC 9003 §2)"
                )
            }
            BgpValidationWarning::ShutdownCommunicationInvalidUtf8 { reason } => write!(
                f,
                "Shutdown Communication is not valid UTF-8: {reason} (RFC 9003 §2, §4)"
            ),
            BgpValidationWarning::UnexpectedMessageTypeDataLength { subcode, length } => write!(
                f,
                "Finite State Machine Error NOTIFICATION subcode {subcode} carries {length} Data octet(s); the unexpected message type is 1 octet (RFC 6608 §4)"
            ),
            BgpValidationWarning::TransportClassInvalidExtendedCommunity {
                subtype,
                transitive,
            } => {
                let kind = if *transitive {
                    "transitive (0x0a)"
                } else {
                    "non-transitive (0x4a)"
                };
                write!(
                    f,
                    "Invalid {kind} Transport Class extended community with subtype 0x{subtype:02x}; only subtype 0x02 (Route Target) is defined (RFC 9832 §4.3, §7.14)"
                )
            }
            BgpValidationWarning::FlowSpecRedirectToIpv4Ignored => write!(
                f,
                "Flow-Spec redirect-to-IPv4 extended community is invalid and ignored because AS_PATH contains an AS_SET or AS_CONFED_SET segment (RFC 10085 §2.1)"
            ),
            BgpValidationWarning::FlowSpecRedirectToIpv6Ignored => write!(
                f,
                "Flow-Spec redirect-to-IPv6 extended community is invalid and ignored because AS_PATH contains an AS_SET or AS_CONFED_SET segment (RFC 10085 §2.1)"
            ),
            BgpValidationWarning::ClassfulTransportPrefixSidTransposition => write!(
                f,
                "BGP CT route carries a Prefix-SID with the SRv6 Transposition Scheme enabled (RFC 9832 §11.3.2.1)"
            ),
            BgpValidationWarning::BmpStatsInvalidLength {
                stat_type,
                stat_len,
                expected,
            } => write!(
                f,
                "BMP Statistics Report statistic type {stat_type} has Stat Len {stat_len}, expected {expected} (RFC 9972 §3.1)"
            ),
            BgpValidationWarning::BmpStatsDuplicateGlobal { stat_type } => write!(
                f,
                "BMP Statistics Report repeats global statistic type {stat_type} (RFC 9972 §3.1)"
            ),
            BgpValidationWarning::BmpStatsDuplicateAfiSafi {
                stat_type,
                afi,
                safi,
            } => write!(
                f,
                "BMP Statistics Report repeats per-AFI/SAFI statistic type {stat_type} for AFI {afi}/SAFI {safi} (RFC 9972 §3.1)"
            ),
            BgpValidationWarning::BmpStatsPeerTypeMismatch { stat_type } => write!(
                f,
                "BMP Statistics Report statistic type {stat_type} disagrees with the Per-Peer Header Peer Type (RFC 9972 §3.1, §5)"
            ),
            BgpValidationWarning::BmpStatsCountDiscrepancy {
                global_stat_type,
                global_value,
                per_afi_sum,
            } => write!(
                f,
                "BMP Statistics Report global statistic type {global_stat_type} is {global_value} but its per-AFI/SAFI counts sum to {per_afi_sum} (RFC 9972 §5)"
            ),
            BgpValidationWarning::BmpPeerUpInvalidVrTableNameLength { info_len } => write!(
                f,
                "BMP Peer Up VRF/Table Name TLV length {info_len} is outside 1-255 bytes (RFC 9736 §3.3, RFC 9069 §5.2.1)"
            ),
            BgpValidationWarning::BmpPeerUpInvalidVrTableNameUtf8 { info_len } => write!(
                f,
                "BMP Peer Up VRF/Table Name TLV ({info_len} bytes) is not valid UTF-8 (RFC 9736 §3.3)"
            ),
            BgpValidationWarning::BmpLocalRibPeerUpMissingFourOctetAs => write!(
                f,
                "BMP Loc-RIB Peer Up Sent OPEN lacks the 4-octet ASN capability (RFC 9069 §5.2)"
            ),
            BgpValidationWarning::BmpLocalRibPeerUpMissingAddressFamily => write!(
                f,
                "BMP Loc-RIB Peer Up OPEN message does not indicate the address family capabilities (RFC 9069 §6.1.1)"
            ),
            BgpValidationWarning::BmpLocalRibPeerDownInvalidReason { reason } => write!(
                f,
                "BMP Loc-RIB Peer Down Notification uses reason code {reason}, expected 6 (RFC 9069 §5.3)"
            ),
            BgpValidationWarning::BmpLocallySourcedRouteNotLocalRib => write!(
                f,
                "BMP Route Monitoring conveys a locally sourced route (empty AS_PATH) without the Loc-RIB Instance Peer Type (RFC 9069 §4.2)"
            ),
            BgpValidationWarning::RouteRefreshOrfInvalidMaxLen {
                orf_type,
                max_len,
                max_afi_len,
            } => write!(
                f,
                "ROUTE-REFRESH ORF-Type {orf_type} entry Maxlen/Minlen {max_len} exceeds the AFI maximum {max_afi_len} (RFC 5292 §2)"
            ),
            BgpValidationWarning::RouteRefreshOrfMalformed { reason } => write!(
                f,
                "ROUTE-REFRESH ORF data is malformed: {reason} (RFC 5291 §4, RFC 5292 §2)"
            ),
            BgpValidationWarning::GeoPeerTableMixedNanCoordinates { peer_index } => match peer_index
            {
                Some(index) => write!(
                    f,
                    "GEO_PEER_TABLE peer entry {index} mixes WGS84 coordinates and NAN values (RFC 6397 §4.1)"
                ),
                None => write!(
                    f,
                    "GEO_PEER_TABLE collector coordinates mix WGS84 coordinates and NAN values (RFC 6397 §4.1)"
                ),
            },
        }
    }
}

/// Result type for BGP attribute parsing that includes validation warnings
#[derive(Debug, Clone)]
pub struct BgpValidationResult<T> {
    pub value: T,
    pub warnings: Vec<BgpValidationWarning>,
}

impl<T> BgpValidationResult<T> {
    pub fn new(value: T) -> Self {
        Self {
            value,
            warnings: Vec::new(),
        }
    }

    pub fn with_warnings(value: T, warnings: Vec<BgpValidationWarning>) -> Self {
        Self { value, warnings }
    }

    pub fn add_warning(&mut self, warning: BgpValidationWarning) {
        self.warnings.push(warning);
    }

    pub fn has_warnings(&self) -> bool {
        !self.warnings.is_empty()
    }
}
