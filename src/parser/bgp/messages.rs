use crate::models::*;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::convert::TryFrom;
use std::net::Ipv4Addr;

use crate::encoder::sink::{put_u16_len_slice, put_u8_len_slice, with_u16_len};
use crate::error::{
    check_max, BgpValidationResult, BgpValidationWarning, EncodingError, ParserError,
    ValidationAction,
};
use crate::models::capabilities::BgpCapabilityType;
#[cfg(test)]
use crate::models::capabilities::{
    AddPathCapability, BgpExtendedMessageCapability, FourOctetAsCapability, RouteRefreshCapability,
};
use crate::models::error::BgpError;
use crate::parser::bgp::attributes::{parse_route_attributes, RouteAttributeParts};
use crate::parser::{encode_nlri_prefixes, parse_nlri_list_slice, ReadUtils};
use log::warn;
use zerocopy::big_endian::{U16, U32};
use zerocopy::{Immutable, IntoBytes, KnownLayout};

/// On-wire BGP OPEN fixed header layout (10 bytes, network byte order).
#[derive(IntoBytes, KnownLayout, Immutable)]
#[repr(C)]
struct RawBgpOpenHeader {
    version: u8,
    asn: U16,
    hold_time: U16,
    bgp_identifier: U32,
    opt_params_len: u8,
}

const _: () = assert!(size_of::<RawBgpOpenHeader>() == 10);

/// On-wire BGP ROUTE-REFRESH fixed body layout (4 bytes, network byte order).
/// RFC 2918; the reserved byte carries the message subtype per RFC 7313.
#[derive(IntoBytes, KnownLayout, Immutable)]
#[repr(C)]
struct RawRouteRefreshHeader {
    afi: U16,
    subtype: u8,
    safi: u8,
}

const _: () = assert!(size_of::<RawRouteRefreshHeader>() == 4);

fn read_and_validate_bgp_marker_mode(data: &mut Bytes, quiet: bool) -> Result<bool, ParserError> {
    data.has_n_remaining(16)?;

    let mut marker = [0u8; 16];
    data.copy_to_slice(&mut marker);
    if marker != [0xFF; 16] {
        if !quiet {
            warn_on_bad_bgp_marker();
        }
        return Ok(true);
    }

    Ok(false)
}

/// Report a BGP marker that is not 16 bytes of `0xFF` (RFC 4271 section 4.1).
///
/// Shared by the owned parser and the fast element scan so both paths log the same message.
pub(crate) fn warn_on_bad_bgp_marker() {
    warn!("BGP message marker is not all 0xFF bytes (invalid per RFC 4271)");
}

/// How many body octets to read for a BGP message whose header declares `length` octets in all.
///
/// `available` is what the buffer holds after the 19-octet header. A declared length that runs
/// past it is clamped, so a truncated message is still read as far as it goes, and octets after
/// the declared length are left in the buffer. RFC 4271 §4.3 derives the NLRI length from the
/// header length, so a truncated UPDATE silently loses its last prefixes: both mismatches are
/// logged against the declared length. Comparing the clamped value instead, as this did before,
/// could never report the truncated case.
///
/// The caller has already rejected a `length` below 19.
fn bgp_body_length_mode(length: u16, available: usize, quiet: bool) -> usize {
    let declared = (length as usize).saturating_sub(19);
    if !quiet {
        warn_on_body_length_mismatch(declared, available);
    }
    declared.min(available)
}

/// Report a BGP message whose declared body length disagrees with the octets present.
///
/// The borrowed element walk frames the message itself instead of going through
/// [`bgp_body_length`], so it reports a truncation through this function to use the same words: the
/// last prefixes a cut-short UPDATE loses are otherwise invisible on that path.
pub(crate) fn warn_on_body_length_mismatch(declared: usize, available: usize) {
    if declared != available {
        warn!(
            "BGP message length {} does not match the actual length {} (parsing BGP message)",
            declared, available
        );
    }
}

/// Validate a BGP message header's `length` against its message type's own limits.
///
/// Both the owned parser and the route iterator call this so they reject the same lengths with
/// the same message. RFC 8654 raises the maximum to 65535 octets for UPDATE, NOTIFICATION and
/// ROUTE-REFRESH only: OPEN stays at 4096 octets, and RFC 4271 section 4.4 fixes KEEPALIVE at the
/// 19-octet header alone, so a longer KEEPALIVE has no body to decode and must not be accepted as
/// an empty one.
pub(crate) fn validate_bgp_message_length(
    msg_type: BgpMessageType,
    length: u16,
) -> Result<(), ParserError> {
    match msg_type {
        BgpMessageType::OPEN if length > 4096 => Err(ParserError::ParseError(format!(
            "BGP OPEN message length {length} exceeds maximum allowed 4096 bytes (RFC 8654)"
        ))),
        BgpMessageType::KEEPALIVE if length != 19 => Err(ParserError::ParseError(format!(
            "BGP KEEPALIVE message length {length} must be 19 bytes (RFC 4271 §4.4)"
        ))),
        _ => Ok(()),
    }
}

/// BGP message
///
/// Format:
/// ```text
/// 0                   1                   2                   3
/// 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                                                               |
/// +                                                               +
/// |                                                               |
/// +                                                               +
/// |                           Marker                              |
/// +                                                               +
/// |                                                               |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |          Length               |      Type     |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
pub fn parse_bgp_message(
    data: &mut Bytes,
    add_path: bool,
    asn_len: &AsnLength,
) -> Result<BgpMessage, ParserError> {
    parse_bgp_message_with_warnings(data, add_path, asn_len).map(|result| result.value)
}

/// Parse one BGP message from an envelope that must contain exactly this
/// message (for example a BGP4MP record); extra trailing bytes are reported.
pub(crate) fn parse_bgp_message_exact(
    data: &mut Bytes,
    add_path: bool,
    asn_len: &AsnLength,
) -> Result<BgpMessage, ParserError> {
    parse_bgp_message_with_warnings_mode(data, add_path, asn_len, true).map(|result| result.value)
}

/// Parse a BGP message and report the message-header validation findings that
/// do not prevent parsing (RFC 4271 §4.1 / §6.1, RFC 4271bis §5.1 / §8.2):
/// a Marker that is not all 0xFF, a Length above the 4096-octet base limit, and
/// a Length that disagrees with the octets present.
///
/// Header framing errors that leave the message unparseable (Length below 19,
/// an unknown message type, KEEPALIVE Length other than 19, OPEN above 4096)
/// remain fatal [`ParserError`]s, as in [`parse_bgp_message`]. For UPDATE
/// messages the same findings are also appended to
/// `attributes.validation_warnings()` so record-level warning collection sees
/// them; the returned list holds the message-header findings only.
pub fn parse_bgp_message_with_warnings(
    data: &mut Bytes,
    add_path: bool,
    asn_len: &AsnLength,
) -> Result<BgpValidationResult<BgpMessage>, ParserError> {
    parse_bgp_message_with_warnings_mode(data, add_path, asn_len, false)
}

fn parse_bgp_message_with_warnings_mode(
    data: &mut Bytes,
    add_path: bool,
    asn_len: &AsnLength,
    require_exact_length: bool,
) -> Result<BgpValidationResult<BgpMessage>, ParserError> {
    let (msg_type, mut msg_data, warnings) =
        read_bgp_message_header_with_mode(data, require_exact_length)?;
    let mut message = match msg_type {
        BgpMessageType::OPEN => BgpMessage::Open(parse_bgp_open_message(&mut msg_data)?),
        BgpMessageType::UPDATE => {
            BgpMessage::Update(parse_bgp_update_message(msg_data, add_path, asn_len)?)
        }
        BgpMessageType::NOTIFICATION => {
            BgpMessage::Notification(parse_bgp_notification_message(msg_data)?)
        }
        BgpMessageType::KEEPALIVE => BgpMessage::KeepAlive,
        BgpMessageType::ROUTE_REFRESH => {
            BgpMessage::RouteRefresh(parse_bgp_route_refresh_message(&mut msg_data)?)
        }
    };
    if let BgpMessage::Update(update) = &mut message {
        // Header findings come first so attributes.validation_warnings() keeps
        // record traversal order (header, then attributes).
        let mut all = warnings.clone();
        all.append(&mut update.attributes.validation_warnings);
        update.attributes.validation_warnings = all;
    }
    Ok(BgpValidationResult::with_warnings(message, warnings))
}

/// Read and validate the BGP message header and split off the message body.
///
/// This is the single framing check for both the full message parser and the route-only
/// projection: marker, length range, message type, per-type length limits and body split.
pub(crate) fn read_bgp_message_header(
    data: &mut Bytes,
) -> Result<(BgpMessageType, Bytes), ParserError> {
    let (msg_type, msg_data, _warnings) = read_bgp_message_header_with_warnings(data)?;
    Ok((msg_type, msg_data))
}

pub(crate) fn read_bgp_message_header_with_warnings(
    data: &mut Bytes,
) -> Result<(BgpMessageType, Bytes, Vec<BgpValidationWarning>), ParserError> {
    read_bgp_message_header_with_mode(data, true)
}

/// Read the BGP header for diagnostics collection without repeating `log::warn!`
/// messages that the record's parse already emitted.
pub(crate) fn read_bgp_message_header_with_warnings_quiet(
    data: &mut Bytes,
) -> Result<(BgpMessageType, Bytes, Vec<BgpValidationWarning>), ParserError> {
    read_bgp_message_header_with_mode_and_quiet(data, true, true)
}

fn read_bgp_message_header_with_mode(
    data: &mut Bytes,
    require_exact_length: bool,
) -> Result<(BgpMessageType, Bytes, Vec<BgpValidationWarning>), ParserError> {
    read_bgp_message_header_with_mode_and_quiet(data, require_exact_length, false)
}

fn read_bgp_message_header_with_mode_and_quiet(
    data: &mut Bytes,
    require_exact_length: bool,
    quiet: bool,
) -> Result<(BgpMessageType, Bytes, Vec<BgpValidationWarning>), ParserError> {
    data.has_n_remaining(19)?;
    let mut warnings = Vec::new();
    if read_and_validate_bgp_marker_mode(data, quiet)? {
        warnings.push(BgpValidationWarning::MessageHeaderConnectionNotSynchronized);
    }

    /*
    This 2-octet unsigned integer indicates the total length of the
    message, including the header in octets.  Thus, it allows one
    to locate the (Marker field of the) next message in the TCP
    stream.  The value of the Length field MUST always be at least
    19 and no greater than 4096, and MAY be further constrained,
    depending on the message type.  "padding" of extra data after
    the message is not allowed.  Therefore, the Length field MUST
    have the smallest value required, given the rest of the
    message.
    */
    let length = data.read_u16()?;

    // Validate message length according to RFC 8654
    // For now, we allow extended messages for all message types except when we know
    // for certain that extended messages are not supported.
    // RFC 8654: Extended messages up to 65535 bytes are allowed for all message types
    // except OPEN and KEEPALIVE (which remain limited to 4096 bytes).
    // However, since we're parsing MRT data without session context, we'll be permissive.
    let max_length = 65535; // RFC 8654 maximum
    if !(19..=max_length).contains(&length) {
        return Err(ParserError::ParseError(format!(
            "invalid BGP message length {length}"
        )));
    }

    let msg_type: BgpMessageType = match BgpMessageType::try_from(data.read_u8()?) {
        Ok(t) => t,
        Err(_) => {
            return Err(ParserError::ParseError(
                "Unknown BGP Message Type".to_string(),
            ))
        }
    };

    // Additional validation for OPEN and KEEPALIVE messages per RFC 8654
    validate_bgp_message_length(msg_type, length)?;

    if length > 4096 && !matches!(msg_type, BgpMessageType::OPEN | BgpMessageType::KEEPALIVE) {
        warnings.push(BgpValidationWarning::MessageHeaderLengthTooLarge { length });
    }

    let declared_body = (length as usize).saturating_sub(19);
    let available = data.remaining();
    if declared_body > available || (require_exact_length && declared_body != available) {
        warnings.push(BgpValidationWarning::MessageHeaderLengthMismatch {
            declared: declared_body,
            actual: available,
        });
    }

    let bgp_msg_length = bgp_body_length_mode(length, available, quiet);
    let msg_data = data.split_to(bgp_msg_length);
    Ok((msg_type, msg_data, warnings))
}

/// Parse BGP ROUTE-REFRESH message.
///
/// RFC 2918 body: AFI (2 bytes), Reserved (1 byte), SAFI (1 byte). RFC 7313
/// redefines the reserved byte as a message subtype. Any trailing bytes (such
/// as ORF entries per RFC 5291) are retained raw.
pub fn parse_bgp_route_refresh_message(
    input: &mut Bytes,
) -> Result<BgpRouteRefreshMessage, ParserError> {
    input.has_n_remaining(4)?;
    let mut header_bytes = [0u8; 4];
    input.copy_to_slice(&mut header_bytes);
    Ok(BgpRouteRefreshMessage {
        afi: u16::from_be_bytes([header_bytes[0], header_bytes[1]]),
        subtype: header_bytes[2],
        safi: header_bytes[3],
        data: input.split_to(input.remaining()).to_vec(),
    })
}

impl BgpRouteRefreshMessage {
    pub fn encode(&self) -> Bytes {
        let raw = RawRouteRefreshHeader {
            afi: U16::new(self.afi),
            subtype: self.subtype,
            safi: self.safi,
        };
        let mut bytes = BytesMut::with_capacity(4 + self.data.len());
        bytes.put_slice(raw.as_bytes());
        bytes.put_slice(&self.data);
        bytes.freeze()
    }
}

/// Parse BGP NOTIFICATION message.
///
/// The BGP NOTIFICATION messages contains BGP error codes received from a connected BGP router. The
/// error code is parsed into [BgpError] data structure and any unknown codes will produce warning
/// messages, but not critical errors.
///
pub fn parse_bgp_notification_message(
    mut input: Bytes,
) -> Result<BgpNotificationMessage, ParserError> {
    let error_code = input.read_u8()?;
    let error_subcode = input.read_u8()?;

    Ok(BgpNotificationMessage {
        error: BgpError::new(error_code, error_subcode),
        data: input.read_n_bytes(input.len())?,
    })
}

impl BgpNotificationMessage {
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::new();
        let (code, subcode) = self.error.get_codes();
        buf.put_u8(code);
        buf.put_u8(subcode);
        buf.put_slice(&self.data);
        buf.freeze()
    }
}

/// Parse a sequence of BGP Capability TLVs (`<Code, Length, Value>`, RFC 5492
/// §3). Stops when fewer than two octets remain so the caller can report a
/// trailing fragment. Used for the Capabilities optional parameter (RFC 5492)
/// and for the Data field of an Unsupported Capability NOTIFICATION.
pub fn parse_capability_tlvs(param_data: &mut Bytes) -> Result<Vec<Capability>, ParserError> {
    let mut capacities = vec![];
    while param_data.remaining() >= 2 {
        // capability codes:
        // https://www.iana.org/assignments/capability-codes/capability-codes.xhtml#capability-codes-2
        let code = param_data.read_u8()?;
        let len = param_data.read_u8()? as u16; // Capability length is ALWAYS 1 byte per RFC 5492

        let capability_data = param_data.read_n_bytes(len as usize)?;
        let capability_type = BgpCapabilityType::from(code);

        // Parse recognized capability types through the shared dispatch helper
        // with fallback to raw bytes.
        let capability_value =
            match crate::models::capabilities::parse_known_capability(code, &capability_data) {
                Some(Ok(parsed)) => parsed,
                _ => CapabilityValue::Raw(capability_data),
            };

        capacities.push(Capability {
            ty: capability_type,
            value: capability_value,
        });
    }
    Ok(capacities)
}

/// Parse BGP OPEN message.
///
/// The parsing of BGP OPEN message also includes decoding the BGP capabilities.
///
/// RFC 4271: <https://datatracker.ietf.org/doc/html/rfc4271>
/// ```text
///       0                   1                   2                   3
///       0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
///       +-+-+-+-+-+-+-+-+
///       |    Version    |
///       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///       |     My Autonomous System      |
///       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///       |           Hold Time           |
///       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///       |                         BGP Identifier                        |
///       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///       | Opt Parm Len  |
///       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///       |                                                               |
///       |             Optional Parameters (variable)                    |
///       |                                                               |
///       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
///
///       0                   1
///       0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5
///       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-...
///       |  Parm. Type   | Parm. Length  |  Parameter Value (variable)
///       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-...
/// ```
pub fn parse_bgp_open_message(input: &mut Bytes) -> Result<BgpOpenMessage, ParserError> {
    input.has_n_remaining(10)?;
    let mut header_bytes = [0u8; 10];
    input.copy_to_slice(&mut header_bytes);
    let version = header_bytes[0];
    let asn = Asn::new_16bit(u16::from_be_bytes([header_bytes[1], header_bytes[2]]));
    let hold_time = u16::from_be_bytes([header_bytes[3], header_bytes[4]]);
    let bgp_identifier = Ipv4Addr::new(
        header_bytes[5],
        header_bytes[6],
        header_bytes[7],
        header_bytes[8],
    );
    let mut opt_params_len: u16 = header_bytes[9] as u16;

    let mut extended_length = false;
    let mut first = true;

    // RFC 4271 §4.2: in a standard OPEN the Opt Parm Len field is the exact
    // length of the Optional Parameters field that follows the fixed header.
    // Extended framing (RFC 9072) is signalled by Opt Parm Len 255 and a
    // leading type-255 octet, and carries its own 2-octet length inside the
    // loop. Bytes beyond the declared field used to be parsed as parameters.
    if opt_params_len == 0 && input.first() == Some(&u8::MAX) {
        return Err(ParserError::ParseError(
            "RFC 9072 violation: Non-Extended Optional Parameters Length must not be 0 when using extended format".to_string()
        ));
    }
    let extended_framing = opt_params_len != 0 && input.first() == Some(&u8::MAX);
    if !extended_framing && opt_params_len as usize != input.remaining() {
        return Err(ParserError::ParseError(format!(
            "BGP OPEN optional parameters length {opt_params_len} does not match the remaining {} bytes",
            input.remaining()
        )));
    }

    let mut params: Vec<OptParam> = vec![];
    while input.remaining() >= 2 {
        let mut param_type = input.read_u8()?;
        if first {
            // first parameter, check if it is extended length message
            if opt_params_len != 0 && param_type == 255 {
                // RFC 9072: https://datatracker.ietf.org/doc/rfc9072/
                //
                // 0                   1                   2                   3
                // 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
                //     +-+-+-+-+-+-+-+-+
                //     |    Version    |
                //     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
                //     |     My Autonomous System      |
                //     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
                //     |           Hold Time           |
                //     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
                //     |                         BGP Identifier                        |
                //     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
                //     |Non-Ext OP Len.|Non-Ext OP Type|  Extended Opt. Parm. Length   |
                //     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
                //     |                                                               |
                //     |             Optional Parameters (variable)                    |
                //     |                                                               |
                //     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
                //
                //         Figure 1: Extended Encoding OPEN Format
                extended_length = true;
                opt_params_len = input.read_u16()?;
                if opt_params_len == 0 {
                    break;
                }
                // let pos_end = input.position() + opt_params_len as u64;
                if input.remaining() != opt_params_len as usize {
                    return Err(ParserError::ParseError(format!(
                        "BGP OPEN Extended Optional Parameters Length {} does not match the remaining {} octets (RFC 9072 §3)",
                        opt_params_len,
                        input.remaining()
                    )));
                }

                param_type = input.read_u8()?;
            }
            first = false;
        }
        // reaching here means all the remain params are regular non-extended-length parameters

        let param_len = match extended_length {
            true => input.read_u16()?,
            false => input.read_u8()? as u16,
        };

        // https://tools.ietf.org/html/rfc3392
        // https://www.iana.org/assignments/bgp-parameters/bgp-parameters.xhtml#bgp-parameters-11

        let param_value = match param_type {
            2 => {
                // Split off only the bytes for this parameter to avoid consuming other parameters
                input.has_n_remaining(param_len as usize)?;
                let mut param_data = input.split_to(param_len as usize);

                let capacities = parse_capability_tlvs(&mut param_data)?;
                if param_data.remaining() != 0 {
                    return Err(ParserError::ParseError(format!(
                        "BGP OPEN capability parameter has {} trailing byte(s)",
                        param_data.remaining()
                    )));
                }

                ParamValue::Capacities(capacities)
            }
            _ => {
                // unsupported param, read as raw bytes
                let bytes = input.read_n_bytes(param_len as usize)?;
                ParamValue::Raw(bytes)
            }
        };
        params.push(OptParam {
            param_type,
            param_value,
        });
    }
    if input.remaining() != 0 {
        return Err(ParserError::ParseError(format!(
            "BGP OPEN has {} trailing byte(s) after the optional parameters",
            input.remaining()
        )));
    }

    Ok(BgpOpenMessage {
        version,
        asn,
        hold_time,
        bgp_identifier,
        extended_length,
        opt_params: params,
    })
}

fn encode_bgp_open_param_value(param: &OptParam) -> Result<Bytes, EncodingError> {
    let mut buf = BytesMut::new();
    match &param.param_value {
        ParamValue::Capacities(capacities) => {
            for cap in capacities {
                buf.put_u8(cap.ty.into());
                let encoded_value = match &cap.value {
                    CapabilityValue::MultiprotocolExtensions(mp) => mp.encode(),
                    CapabilityValue::RouteRefresh(rr) => rr.encode(),
                    CapabilityValue::EnhancedRouteRefresh(err) => err.encode(),
                    CapabilityValue::ExtendedNextHop(enh) => enh.encode(),
                    CapabilityValue::GracefulRestart(gr) => gr.encode(),
                    CapabilityValue::FourOctetAs(foa) => foa.encode(),
                    CapabilityValue::AddPath(ap) => ap.encode(),
                    CapabilityValue::BgpRole(br) => br.encode(),
                    CapabilityValue::BgpExtendedMessage(bem) => bem.encode(),
                    CapabilityValue::Bgpsec(cap) => cap.encode(),
                    CapabilityValue::LongLivedGracefulRestart(llgr) => llgr.encode(),
                    CapabilityValue::Raw(raw) => Bytes::from(raw.clone()),
                };
                put_u8_len_slice(&mut buf, "BGP capability value length", &encoded_value)?;
            }
        }
        ParamValue::Raw(bytes) => buf.put_slice(bytes),
    }
    Ok(buf.freeze())
}

impl BgpOpenMessage {
    pub fn encode(&self) -> Result<Bytes, EncodingError> {
        let encoded_params: Vec<(u8, Bytes)> = self
            .opt_params
            .iter()
            .map(|param| {
                // RFC 9072 reserves optional parameter type 255 as the
                // extended-length marker; emitting it as a real parameter
                // would be misparsed on the receiving side.
                if param.param_type == u8::MAX {
                    return Err(EncodingError::unencodable(
                        "BGP OPEN optional parameter type",
                        "type 255 is reserved by RFC 9072 as the extended-length marker",
                    ));
                }
                Ok((param.param_type, encode_bgp_open_param_value(param)?))
            })
            .collect::<Result<_, _>>()?;

        let values_len: usize = encoded_params.iter().map(|(_, value)| value.len()).sum();
        // Non-extended framing spends 2 header octets (type + 1-octet length) per
        // parameter; if that would overflow the single-octet aggregate length field
        // we must switch to RFC 9072 extended framing (3 header octets each).
        let non_extended_params_len = 2 * encoded_params.len() + values_len;
        let use_extended_length =
            self.extended_length || non_extended_params_len > u8::MAX as usize;
        let per_param_header = if use_extended_length { 3 } else { 2 };
        let encoded_params_len = per_param_header * encoded_params.len() + values_len;

        let mut buf = BytesMut::with_capacity(
            size_of::<RawBgpOpenHeader>()
                + encoded_params_len
                + if use_extended_length { 3 } else { 0 },
        );
        let raw_header = RawBgpOpenHeader {
            version: self.version,
            asn: U16::new(self.asn.into()),
            hold_time: U16::new(self.hold_time),
            bgp_identifier: U32::new(u32::from(self.bgp_identifier)),
            opt_params_len: if use_extended_length {
                u8::MAX
            } else {
                encoded_params_len as u8
            },
        };
        buf.extend_from_slice(raw_header.as_bytes());

        if use_extended_length {
            // RFC 9072: type 255 signals a two-octet aggregate length and
            // two-octet lengths for each optional parameter.
            check_max(
                "BGP OPEN extended optional parameters total length",
                encoded_params_len,
                u16::MAX as usize,
            )?;
            buf.put_u8(u8::MAX);
            buf.put_u16(encoded_params_len as u16);
        }

        for (param_type, value) in encoded_params {
            buf.put_u8(param_type);
            if use_extended_length {
                // Cannot overflow: the aggregate check above bounds
                // encoded_params_len, and each value.len() <= encoded_params_len - 3.
                debug_assert!(value.len() <= u16::MAX as usize);
                buf.put_u16(value.len() as u16);
            } else {
                // Fits in a u8: use_extended_length is set above whenever the
                // non-extended framing (2 + value.len() per param) would exceed u8::MAX.
                buf.put_u8(value.len() as u8);
            }
            buf.put_slice(&value);
        }
        Ok(buf.freeze())
    }
}

/// read nlri portion of a bgp update message.
///
/// Returns `Ok(vec![])` for empty NLRI. Returns `Err` for malformed NLRI
/// (invalid prefix lengths, truncated data), so that the caller
/// in `parse_bgp_update_message` can convert it to a `MalformedNlri` warning.
fn read_nlri(input: &[u8], afi: &Afi, add_path: bool) -> Result<Vec<NetworkPrefix>, ParserError> {
    let length = input.len();
    if length == 0 {
        return Ok(vec![]);
    }
    if length == 1 && input[0] != 0 {
        // A single non-zero byte cannot be a valid NLRI: a valid 1-byte NLRI
        // encodes only the default route (prefix length 0, no prefix octets).
        warn!("seeing strange one-byte NLRI field (parsing NLRI in BGP UPDATE message)");
        return Err(ParserError::ParseError(
            "one-byte NLRI field with non-zero value is not a valid encoding".to_string(),
        ));
    }

    parse_nlri_list_slice(input, add_path, afi)
}

/// read bgp update message.
///
/// RFC: <https://tools.ietf.org/html/rfc4271#section-4.3>
///
/// Per RFC 7606, NLRI parse errors are non-fatal: the message is returned with
/// partial data and a [`BgpValidationWarning::MalformedNlri`] appended to
/// `attributes.validation_warnings`. Callers that want RFC 7606 treat-as-withdrawal
/// semantics can inspect the warnings and act accordingly. Attribute-section
/// framing errors (wrong length fields, truncated data) remain fatal.
pub fn parse_bgp_update_message(
    input: Bytes,
    add_path: bool,
    asn_len: &AsnLength,
) -> Result<BgpUpdateMessage, ParserError> {
    let BgpUpdateSections {
        withdrawn_prefixes,
        withdrawn_nlri_error,
        withdrawn_bytes_length,
        attribute_bytes,
        announced_prefixes,
        announced_nlri_error,
        announced_bytes_present,
    } = split_bgp_update_sections(input, add_path)?;
    let family = crate::parser::bgp::attributes::peek_update_family(
        &attribute_bytes,
        announced_bytes_present,
    );
    let mut attributes = crate::parser::bgp::attributes::parse_attributes_for_update(
        attribute_bytes,
        asn_len,
        add_path,
        family,
    )?;
    let mp_reach_has_family = attributes
        .inner
        .iter()
        .any(|attribute| match &attribute.value {
            AttributeValue::MpReachNlri(_) => true,
            AttributeValue::Raw(raw) | AttributeValue::Unknown(raw)
                if raw.code == u8::from(AttrType::MP_REACHABLE_NLRI) =>
            {
                raw.bytes.len() >= 3
            }
            _ => false,
        });
    if announced_bytes_present && !mp_reach_has_family {
        // Classic IPv4 unicast NLRI fixes the route family as (1, 1) when no
        // MP_REACH_NLRI decoded; a malformed MP_REACH stays Raw and does not
        // supply a family for the classic routes.
        crate::parser::bgp::attributes::validate_prefix_sid_classic_nlri(&mut attributes);
    }

    // validate mandatory attributes.
    // Use `announced_bytes_present` (wire-level) rather than
    // `!announced_prefixes.is_empty()` (parse result) so that a malformed
    // NLRI section still triggers mandatory-attribute validation — the
    // UPDATE clearly intended to announce routes.
    let is_announcement =
        announced_bytes_present || attributes.has_attr(AttrType::MP_REACHABLE_NLRI);
    let has_standard_nlri = announced_bytes_present;
    attributes.check_mandatory_attributes(is_announcement, has_standard_nlri);
    // an UPDATE can announce classic IPv4 unicast NLRI next to an MP_REACH_NLRI that carries
    // IPVPN or EVPN routes; D-PATH is invalid on those classic announcements either way, and
    // withdrawals carry no such attributes to judge (RFC 10039 §4)
    attributes.check_domain_path_with_classic_nlri(has_standard_nlri);
    // RFC 4760 §3: an UPDATE carrying no NLRI other than MP_REACH_NLRI should
    // not carry a NEXT_HOP attribute.
    let has_only_mp_reach_nlri =
        attributes.has_attr(AttrType::MP_REACHABLE_NLRI) && !announced_bytes_present;
    attributes.check_next_hop_with_only_mp_reach(has_only_mp_reach_nlri);
    // RFC 4271bis §7.1.1: an UPDATE carrying MP_REACH_NLRI MUST NOT carry
    // NEXT_HOP at all; report the mixed MP_REACH + classic NLRI case as well.
    attributes.check_next_hop_with_mp_reach(
        attributes.has_attr(AttrType::MP_REACHABLE_NLRI),
        announced_bytes_present,
    );
    // RFC 4271bis §13.3.3: NEXT_HOP is only meaningful with the legacy IPv4
    // encoding, so flag it when neither classic NLRI nor MP_REACH_NLRI exists.
    attributes.check_next_hop_without_legacy_nlri(
        attributes.has_attr(AttrType::MP_REACHABLE_NLRI),
        announced_bytes_present,
    );
    // RFC 8205 §3 / §4.1 / §5.2: BGPSEC_PATH replaces AS_PATH, the advertised
    // prefix must be carried in MP_REACH_NLRI, and only one prefix may be
    // advertised in a BGPsec UPDATE. Peer, signing and validation context is
    // out of scope for single-message parsing.
    attributes.check_bgpsec_path_update(&announced_prefixes, announced_bytes_present);

    // Sender-side conformance check: an UPDATE should carry at most one NLRI
    // carrier (WITHDRAWN ROUTES, classic NLRI, MP_REACH_NLRI, or MP_UNREACH_NLRI).
    let nlri_carrier_count = u8::from(withdrawn_bytes_length > 0)
        + u8::from(announced_bytes_present)
        + u8::from(attributes.has_attr(AttrType::MP_REACHABLE_NLRI))
        + u8::from(attributes.has_attr(AttrType::MP_UNREACHABLE_NLRI));
    if nlri_carrier_count > 1 {
        attributes.add_validation_warning(BgpValidationWarning::MultipleNlriCarriers {
            carrier_count: nlri_carrier_count,
        });
    }

    // Sender-side conformance check: trailing bits after the prefix length
    // MUST be zero on transmission and disregarded on receipt. Emit once per
    // affected NLRI section (or per carrying attribute occurrence for the MP
    // sections) with that section's affected prefix count.
    // Note: labeled NLRI prefixes (SAFI 4) are masked during decoding in
    // `parse_prefix_with_masking`, so only unmasked prefix lists are checked.
    let has_trailing_bits = |prefix: &ipnet::IpNet| *prefix != prefix.trunc();
    let withdrawn_trailing = withdrawn_prefixes
        .iter()
        .filter(|p| has_trailing_bits(&p.prefix))
        .count();
    if withdrawn_trailing > 0 {
        attributes.add_validation_warning(BgpValidationWarning::TrailingBitsNonZero {
            nlri_type: "withdrawn",
            attr_occurrence: 0,
            affected_prefixes: withdrawn_trailing,
        });
    }
    let announced_trailing = announced_prefixes
        .iter()
        .filter(|p| has_trailing_bits(&p.prefix))
        .count();
    if announced_trailing > 0 {
        attributes.add_validation_warning(BgpValidationWarning::TrailingBitsNonZero {
            nlri_type: "announced",
            attr_occurrence: 0,
            affected_prefixes: announced_trailing,
        });
    }
    let mut mp_warnings: Vec<BgpValidationWarning> = Vec::new();
    let mut mp_reach_occurrence = 0usize;
    let mut mp_unreach_occurrence = 0usize;
    for attr in &attributes.inner {
        match &attr.value {
            AttributeValue::MpReachNlri(nlri) => {
                let affected = nlri
                    .prefixes
                    .iter()
                    .filter(|p| has_trailing_bits(&p.prefix))
                    .count();
                if affected > 0 {
                    mp_warnings.push(BgpValidationWarning::TrailingBitsNonZero {
                        nlri_type: "mp_reach",
                        attr_occurrence: mp_reach_occurrence,
                        affected_prefixes: affected,
                    });
                }
                mp_reach_occurrence += 1;
            }
            AttributeValue::MpUnreachNlri(nlri) => {
                let affected = nlri
                    .prefixes
                    .iter()
                    .filter(|p| has_trailing_bits(&p.prefix))
                    .count();
                if affected > 0 {
                    mp_warnings.push(BgpValidationWarning::TrailingBitsNonZero {
                        nlri_type: "mp_unreach",
                        attr_occurrence: mp_unreach_occurrence,
                        affected_prefixes: affected,
                    });
                }
                mp_unreach_occurrence += 1;
            }
            // An MP attribute whose value failed to parse is retained as Raw; dissection
            // still numbers it as bgp.attr.14/15, so it occupies an occurrence slot.
            AttributeValue::Raw(raw) if raw.code == u8::from(AttrType::MP_REACHABLE_NLRI) => {
                mp_reach_occurrence += 1;
            }
            AttributeValue::Raw(raw) if raw.code == u8::from(AttrType::MP_UNREACHABLE_NLRI) => {
                mp_unreach_occurrence += 1;
            }
            _ => {}
        }
    }
    for warning in mp_warnings {
        attributes.add_validation_warning(warning);
    }

    // Attach NLRI parse warnings (RFC 7606 §5.3 / RFC 4271 §6.3)
    if let Some(w) = withdrawn_nlri_error {
        attributes.add_validation_warning(w);
    }
    if let Some(w) = announced_nlri_error {
        attributes.add_validation_warning(w);
    }

    Ok(BgpUpdateMessage {
        withdrawn_prefixes,
        attributes,
        announced_prefixes,
    })
}

/// The three byte sections of a BGP UPDATE body.
struct BgpUpdateSections {
    withdrawn_prefixes: Vec<NetworkPrefix>,
    withdrawn_nlri_error: Option<BgpValidationWarning>,
    withdrawn_bytes_length: usize,
    attribute_bytes: Bytes,
    announced_prefixes: Vec<NetworkPrefix>,
    announced_nlri_error: Option<BgpValidationWarning>,
    announced_bytes_present: bool,
}

/// Split a BGP UPDATE body into its withdrawn NLRI, attribute and announced NLRI sections and
/// decode the classic IPv4 NLRI. Malformed NLRI is reported through the returned warnings and
/// leaves an empty prefix list, per RFC 7606.
fn split_bgp_update_sections(
    mut input: Bytes,
    add_path: bool,
) -> Result<BgpUpdateSections, ParserError> {
    // NOTE: AFI for routes outside attributes are IPv4 ONLY.
    let afi = Afi::Ipv4;

    // parse withdrawn prefixes NLRI
    let withdrawn_bytes_length = input.read_u16()? as usize;
    input.has_n_remaining(withdrawn_bytes_length)?;
    let withdrawn_bytes = input.split_to(withdrawn_bytes_length);
    let (withdrawn_prefixes, withdrawn_nlri_error) =
        match read_nlri(withdrawn_bytes.as_ref(), &afi, add_path) {
            Ok(pfxs) => (pfxs, None),
            Err(e) => (
                Vec::new(),
                Some(BgpValidationWarning::MalformedNlri {
                    nlri_type: "withdrawn",
                    reason: e.to_string(),
                    raw_bytes: withdrawn_bytes.to_vec(),
                }),
            ),
        };

    // parse attributes
    let attribute_length = input.read_u16()? as usize;
    input.has_n_remaining(attribute_length)?;
    let attribute_bytes = input.split_to(attribute_length);

    // parse announced prefixes NLRI: the remaining bytes are announced prefixes.
    let announced_bytes_present = !input.is_empty();
    let (announced_prefixes, announced_nlri_error) = match read_nlri(input.as_ref(), &afi, add_path)
    {
        Ok(pfxs) => (pfxs, None),
        Err(e) => (
            Vec::new(),
            Some(BgpValidationWarning::MalformedNlri {
                nlri_type: "announced",
                reason: e.to_string(),
                raw_bytes: input.to_vec(),
            }),
        ),
    };

    Ok(BgpUpdateSections {
        withdrawn_prefixes,
        withdrawn_nlri_error,
        withdrawn_bytes_length,
        attribute_bytes,
        announced_prefixes,
        announced_nlri_error,
        announced_bytes_present,
    })
}

/// A BGP UPDATE body decoded for a route-only consumer: the classic NLRI and only the attribute
/// values a route projection reads.
pub(crate) struct RouteUpdateMessage {
    pub withdrawn_prefixes: Vec<NetworkPrefix>,
    pub announced_prefixes: Vec<NetworkPrefix>,
    pub attributes: RouteAttributeParts,
}

/// Parse a BGP UPDATE body for a route-only consumer.
///
/// The body framing and classic NLRI decoding are shared with [`parse_bgp_update_message`];
/// malformed NLRI is treated the same way (no prefixes); attribute values other than the ones a
/// route projection needs are skipped without decoding.
pub(crate) fn parse_route_update_message(
    input: Bytes,
    add_path: bool,
    asn_len: &AsnLength,
) -> Result<RouteUpdateMessage, ParserError> {
    let sections = split_bgp_update_sections(input, add_path)?;
    let attributes = parse_route_attributes(
        sections.attribute_bytes,
        asn_len,
        add_path,
        None,
        None,
        None,
    )?;
    Ok(RouteUpdateMessage {
        withdrawn_prefixes: sections.withdrawn_prefixes,
        announced_prefixes: sections.announced_prefixes,
        attributes,
    })
}

impl BgpUpdateMessage {
    pub fn encode(&self, asn_len: AsnLength) -> Result<Bytes, EncodingError> {
        let mut bytes = BytesMut::new();

        // withdrawn prefixes
        let withdrawn_bytes = encode_nlri_prefixes(&self.withdrawn_prefixes);
        put_u16_len_slice(
            &mut bytes,
            "BGP UPDATE withdrawn routes length",
            &withdrawn_bytes,
        )?;

        // attributes
        with_u16_len(&mut bytes, "BGP UPDATE total path attribute length", |b| {
            self.attributes.encode_to(asn_len, b)
        })?;

        bytes.extend(encode_nlri_prefixes(&self.announced_prefixes));
        Ok(bytes.freeze())
    }

    /// Strongest conformant receiver action for this UPDATE (RFC 4271bis
    /// §8.4.3.2 missing-NLRI escalation on top of RFC 7606 §3(h)).
    ///
    /// When an UPDATE carries path attributes other than MP_UNREACH_NLRI but
    /// encodes no reachable NLRI, the NLRI may have been truncated or lost; any
    /// encountered error whose action is not `AttributeDiscard` (or `None`)
    /// therefore escalates to `SessionReset`.
    pub fn aggregate_validation_action(&self) -> ValidationAction {
        let action = self.attributes.aggregate_validation_action();
        if matches!(
            action,
            ValidationAction::None | ValidationAction::AttributeDiscard
        ) {
            return action;
        }
        let malformed_attr_section = self.attributes.validation_warnings.iter().any(|warning| {
            matches!(
                warning,
                BgpValidationWarning::MalformedAttributeList { .. }
                    | BgpValidationWarning::AttributeLengthError { .. }
            )
        });
        let has_other_attributes = malformed_attr_section
            || self
                .attributes
                .inner
                .iter()
                .any(|attribute| match &attribute.value {
                    AttributeValue::MpUnreachNlri(_) => false,
                    // A malformed MP_UNREACH_NLRI stays raw; it is still the only path
                    // attribute, not evidence of a lost reachable NLRI section.
                    AttributeValue::Raw(raw)
                        if raw.code == u8::from(AttrType::MP_UNREACHABLE_NLRI) =>
                    {
                        false
                    }
                    _ => true,
                });
        let has_reachable_nlri = !self.announced_prefixes.is_empty()
            || self
                .attributes
                .inner
                .iter()
                .any(|attribute| match &attribute.value {
                    AttributeValue::MpReachNlri(nlri) => !nlri.is_empty(),
                    // A Raw MP_REACH value has the full-form layout: AFI(2),
                    // SAFI(1), next-hop length(1), next hop, reserved(1), NLRI.
                    // Only bytes beyond the reserved octet count as reachable.
                    AttributeValue::Raw(raw) | AttributeValue::Unknown(raw)
                        if raw.code == u8::from(AttrType::MP_REACHABLE_NLRI) =>
                    {
                        let bytes = &raw.bytes;
                        if bytes.len() < 4 {
                            false
                        } else {
                            let nlri_start = 4usize
                                .checked_add(bytes[3] as usize)
                                .and_then(|offset| offset.checked_add(1));
                            nlri_start.is_some_and(|start| start < bytes.len())
                        }
                    }
                    _ => false,
                });
        if has_other_attributes && !has_reachable_nlri {
            ValidationAction::SessionReset
        } else {
            action
        }
    }

    /// Check if this is an end-of-rib message.
    ///
    /// <https://datatracker.ietf.org/doc/html/rfc4724#section-2>
    /// End-of-rib message is a special update message that contains no NLRI or withdrawal NLRI prefixes.
    pub fn is_end_of_rib(&self) -> bool {
        // Any actionable validation warning means the UPDATE is not a clean empty update or
        // empty MP_UNREACH_NLRI: e.g. a malformed NLRI or truncated attribute section leaves no
        // prefixes or attributes behind, but treating it as EOR would make a consumer reset its
        // route table on a broken message. Sender-side conformance findings with
        // `ValidationAction::None` (such as ignored reserved attribute flag bits per RFC 4271
        // §4.3) do not disqualify an otherwise valid End-of-RIB marker.
        if self
            .attributes
            .validation_warnings()
            .iter()
            .any(|w| w.action() != ValidationAction::None)
        {
            return false;
        }

        // there are two cases for end-of-rib message:
        // 1. IPv4 unicast address family: no announced, no withdrawn, no attributes
        // 2. Other cases: no announced, no withdrawal, only MP_UNREACH_NRLI with no prefixes

        if !self.announced_prefixes.is_empty() || !self.withdrawn_prefixes.is_empty() {
            // has announced or withdrawal IPv4 unicast prefixes:
            // definitely not end-of-rib

            return false;
        }

        if self.attributes.inner.is_empty() {
            // no attributes, no prefixes:
            // case 1 end-of-rib
            return true;
        }

        // has some attributes, it can only be withdrawal with no prefixes

        if self.attributes.inner.len() > 1 {
            // has more than one attributes, not end-of-rib
            return false;
        }

        // has exactly one attribute (empty and >1 returned above), check if it is the
        // withdrawal attribute
        if let AttributeValue::MpUnreachNlri(nlri) = &self.attributes.inner[0].value {
            // Every family's collection has to be empty: an EVPN withdrawal
            // carries its routes in `evpn_nlris`, not in `prefixes`.
            if nlri.is_empty() {
                // the only attribute is MP_UNREACH_NLRI with no prefixes:
                // case 2 end-of-rib
                return true;
            }
        }

        // all other cases: not end-of-rib
        false
    }
}

impl BgpMessage {
    /// BGP marker value: 16 bytes of 0xFF (RFC 4271)
    const MARKER: [u8; 16] = [0xFF; 16];

    pub fn encode(&self, asn_len: AsnLength) -> Result<Bytes, EncodingError> {
        let mut bytes = BytesMut::new();
        // RFC 4271: Marker is 16 bytes of 0xFF
        bytes.put_slice(&Self::MARKER);

        let (msg_type, msg_bytes) = match self {
            BgpMessage::Open(msg) => (BgpMessageType::OPEN, msg.encode()?),
            BgpMessage::Update(msg) => (BgpMessageType::UPDATE, msg.encode(asn_len)?),
            BgpMessage::Notification(msg) => (BgpMessageType::NOTIFICATION, msg.encode()),
            BgpMessage::KeepAlive => (BgpMessageType::KEEPALIVE, Bytes::new()),
            BgpMessage::RouteRefresh(msg) => (BgpMessageType::ROUTE_REFRESH, msg.encode()),
        };

        // msg total bytes length = msg bytes + 16 bytes marker + 2 bytes length + 1 byte type
        let total_len = msg_bytes.len() + 16 + 2 + 1;
        check_max("BGP message total length", total_len, u16::MAX as usize)?;
        bytes.put_u16(total_len as u16);
        bytes.put_u8(msg_type as u8);
        bytes.put_slice(&msg_bytes);
        Ok(bytes.freeze())
    }
}

impl From<&BgpElem> for BgpUpdateMessage {
    fn from(elem: &BgpElem) -> Self {
        BgpUpdateMessage {
            withdrawn_prefixes: vec![],
            attributes: Attributes::from(elem),
            announced_prefixes: vec![],
        }
    }
}

impl From<BgpUpdateMessage> for BgpMessage {
    fn from(value: BgpUpdateMessage) -> Self {
        BgpMessage::Update(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::str::FromStr;

    #[test]
    fn test_truncated_attribute_section_is_not_end_of_rib() {
        // Attribute section length is 3, but its first attribute header claims 6 bytes.
        let msg = parse_bgp_update_message(
            Bytes::from_static(&[0x00, 0x00, 0x00, 0x03, 0x80, 0x0f, 0x06]),
            false,
            &AsnLength::Bits32,
        )
        .unwrap();
        assert!(msg.attributes.has_validation_warnings());
        assert!(!msg.is_end_of_rib());
    }

    #[test]
    fn test_truncated_attribute_header_is_not_end_of_rib() {
        // A one- or two-byte attribute section ends before a complete attribute header.
        for section in [vec![0x80u8], vec![0x80, 0x0f]] {
            let mut raw = vec![0x00, 0x00, 0x00, section.len() as u8];
            raw.extend_from_slice(&section);
            let msg =
                parse_bgp_update_message(Bytes::from(raw), false, &AsnLength::Bits32).unwrap();
            assert!(msg.attributes.has_validation_warnings());
            assert!(!msg.is_end_of_rib());
        }
    }

    #[test]
    fn test_malformed_nlri_is_not_end_of_rib() {
        // A single withdrawn NLRI with a non-zero host-byte encoding is malformed. The parser keeps
        // the message and reports a warning; with no prefixes left, it must not read as an EOR.
        let msg = parse_bgp_update_message(
            Bytes::from_static(&[0x00, 0x01, 0x18, 0x00, 0x00]),
            false,
            &AsnLength::Bits32,
        )
        .unwrap();
        assert!(msg.attributes.has_validation_warnings());
        assert!(!msg.is_end_of_rib());
    }

    #[test]
    fn test_end_of_rib() {
        // No prefixes and empty attributes: end-of-rib
        let attrs = Attributes::default();
        let msg = BgpUpdateMessage {
            withdrawn_prefixes: vec![],
            attributes: attrs,
            announced_prefixes: vec![],
        };
        assert!(msg.is_end_of_rib());

        // single MP_UNREACH_NLRI attribute with no prefixes: end-of-rib
        let attrs = Attributes::from_iter(vec![AttributeValue::MpUnreachNlri(Nlri {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            next_hop: None,
            prefixes: vec![],
            labeled_prefixes: None,
            link_state_nlris: None,
            flowspec_nlris: None,
            evpn_nlris: None,
            ct_nlris: None,
        })]);
        let msg = BgpUpdateMessage {
            withdrawn_prefixes: vec![],
            attributes: attrs,
            announced_prefixes: vec![],
        };
        assert!(msg.is_end_of_rib());

        // EVPN withdrawal: the routes live in `evpn_nlris`, so an empty
        // `prefixes` alone must not read as an end-of-rib marker.
        let withdrawn = EvpnNlri {
            path_id: None,
            route_type: EvpnRouteType::MacIpAdvertisement,
            route_distinguisher: RouteDistinguisher([0, 1, 10, 10, 0, 11, 0, 2]),
            payload: EvpnRoutePayload::MacIpAdvertisement(MacIpAdvertisement {
                esi: [0; 10],
                ethernet_tag_id: 0,
                mac: [0xaa, 0xc1, 0xab, 0x73, 0x01, 0x4d],
                ip: None,
                raw_label: 100,
                raw_label2: None,
            }),
        };
        let attrs = Attributes::from_iter(vec![AttributeValue::MpUnreachNlri(
            Nlri::new_evpn_unreachable(vec![withdrawn.clone()]),
        )]);
        let msg = BgpUpdateMessage {
            withdrawn_prefixes: vec![],
            attributes: attrs,
            announced_prefixes: vec![],
        };
        assert!(!msg.is_end_of_rib(), "an EVPN withdrawal is not an EOR");

        // The same family with no routes is the actual EVPN end-of-rib marker.
        let attrs = Attributes::from_iter(vec![AttributeValue::MpUnreachNlri(
            Nlri::new_evpn_unreachable(vec![]),
        )]);
        let msg = BgpUpdateMessage {
            withdrawn_prefixes: vec![],
            attributes: attrs,
            announced_prefixes: vec![],
        };
        assert!(msg.is_end_of_rib());

        // message with announced prefixes
        let prefix = NetworkPrefix::from_str("192.168.1.0/24").unwrap();
        let attrs = Attributes::default();
        let msg = BgpUpdateMessage {
            withdrawn_prefixes: vec![],
            attributes: attrs,
            announced_prefixes: vec![prefix],
        };
        assert!(!msg.is_end_of_rib());

        // message with withdrawn prefixes
        let prefix = NetworkPrefix::from_str("192.168.1.0/24").unwrap();
        let attrs = Attributes::default();
        let msg = BgpUpdateMessage {
            withdrawn_prefixes: vec![prefix],
            attributes: attrs,
            announced_prefixes: vec![],
        };
        assert!(!msg.is_end_of_rib());

        // NLRI attribute with empty prefixes: NOT end-of-rib
        let attrs = Attributes::from_iter(vec![AttributeValue::MpReachNlri(Nlri {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            next_hop: None,
            prefixes: vec![],
            labeled_prefixes: None,
            link_state_nlris: None,
            flowspec_nlris: None,
            evpn_nlris: None,
            ct_nlris: None,
        })]);
        let msg = BgpUpdateMessage {
            withdrawn_prefixes: vec![],
            attributes: attrs,
            announced_prefixes: vec![],
        };
        assert!(!msg.is_end_of_rib());

        // NLRI attribute with non-empty prefixes
        let attrs = Attributes::from_iter(vec![AttributeValue::MpReachNlri(Nlri {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            next_hop: None,
            prefixes: vec![prefix],
            labeled_prefixes: None,
            link_state_nlris: None,
            flowspec_nlris: None,
            evpn_nlris: None,
            ct_nlris: None,
        })]);
        let msg = BgpUpdateMessage {
            withdrawn_prefixes: vec![],
            attributes: attrs,
            announced_prefixes: vec![],
        };
        assert!(!msg.is_end_of_rib());

        // Unreachable NLRI attribute with non-empty prefixes
        let attrs = Attributes::from_iter(vec![AttributeValue::MpUnreachNlri(Nlri {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            next_hop: None,
            prefixes: vec![prefix],
            labeled_prefixes: None,
            link_state_nlris: None,
            flowspec_nlris: None,
            evpn_nlris: None,
            ct_nlris: None,
        })]);
        let msg = BgpUpdateMessage {
            withdrawn_prefixes: vec![],
            attributes: attrs,
            announced_prefixes: vec![],
        };
        assert!(!msg.is_end_of_rib());

        // message with more than one attributes
        let attrs = Attributes::from_iter(vec![
            AttributeValue::MpUnreachNlri(Nlri {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                next_hop: None,
                prefixes: vec![],
                labeled_prefixes: None,
                link_state_nlris: None,
                flowspec_nlris: None,
                evpn_nlris: None,
                ct_nlris: None,
            }),
            AttributeValue::AtomicAggregate,
        ]);
        let msg = BgpUpdateMessage {
            withdrawn_prefixes: vec![],
            attributes: attrs,
            announced_prefixes: vec![],
        };
        assert!(!msg.is_end_of_rib());
    }

    #[test]
    fn test_invalid_length() {
        let bytes = Bytes::from_static(&[
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, // length
            0x05, // type
        ]);
        let mut data = bytes.clone();
        assert!(parse_bgp_message(&mut data, false, &AsnLength::Bits16).is_err());

        let bytes = Bytes::from_static(&[
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x28, // length
            0x05, // type
        ]);
        let mut data = bytes.clone();
        assert!(parse_bgp_message(&mut data, false, &AsnLength::Bits16).is_err());
    }

    #[test]
    fn test_invalid_type() {
        let bytes = Bytes::from_static(&[
            0xFF, 0xFF, 0xFF, 0xFF, // marker (valid RFC 4271)
            0xFF, 0xFF, 0xFF, 0xFF, // marker
            0xFF, 0xFF, 0xFF, 0xFF, // marker
            0xFF, 0xFF, 0xFF, 0xFF, // marker
            0x00, 0x28, // length
            0x06, // type (unassigned)
        ]);
        let mut data = bytes.clone();
        assert!(parse_bgp_message(&mut data, false, &AsnLength::Bits16).is_err());
    }

    #[test]
    fn test_parse_bgp_route_refresh_message() {
        // BGP portion of MRT record 4978 in
        // https://data.ris.ripe.net/rrc00/2012.07/updates.20120718.2020.gz
        let bytes = Bytes::from_static(&[
            0xFF, 0xFF, 0xFF, 0xFF, // marker
            0xFF, 0xFF, 0xFF, 0xFF, // marker
            0xFF, 0xFF, 0xFF, 0xFF, // marker
            0xFF, 0xFF, 0xFF, 0xFF, // marker
            0x00, 0x17, // length = 23
            0x05, // type = ROUTE-REFRESH
            0x00, 0x01, // AFI = 1 (IPv4)
            0x00, // reserved / subtype
            0x01, // SAFI = 1 (unicast)
        ]);
        let mut data = bytes.clone();
        let msg = parse_bgp_message(&mut data, false, &AsnLength::Bits32).unwrap();
        let refresh = match &msg {
            BgpMessage::RouteRefresh(refresh) => refresh,
            _ => panic!("expected RouteRefresh, got {msg:?}"),
        };
        assert_eq!(msg.msg_type(), BgpMessageType::ROUTE_REFRESH);
        assert_eq!(refresh.afi, 1);
        assert_eq!(refresh.subtype, 0);
        assert_eq!(refresh.safi, 1);
        assert!(refresh.data.is_empty());
        assert_eq!(refresh.afi(), Some(Afi::Ipv4));
        assert_eq!(refresh.safi(), Some(Safi::Unicast));

        // encoding must roundtrip byte-identically
        let encoded = msg.encode(AsnLength::Bits32).unwrap();
        assert_eq!(encoded, bytes);
    }

    #[test]
    fn test_parse_bgp_route_refresh_message_with_orf_data() {
        // RFC 7313 BoRR subtype with trailing ORF bytes; unknown AFI/SAFI values
        // must be preserved rather than rejected.
        let bytes = Bytes::from_static(&[
            0xFF, 0xFF, 0xFF, 0xFF, // marker
            0xFF, 0xFF, 0xFF, 0xFF, // marker
            0xFF, 0xFF, 0xFF, 0xFF, // marker
            0xFF, 0xFF, 0xFF, 0xFF, // marker
            0x00, 0x1A, // length = 26
            0x05, // type = ROUTE-REFRESH
            0x00, 0x63, // AFI = 99, not in the Afi enum
            0x01, // subtype = BoRR
            0x41, // SAFI = 65 (VPLS, not in the Safi enum)
            0xDE, 0xAD, 0xBE, // trailing ORF bytes, kept raw
        ]);
        let mut data = bytes.clone();
        let msg = parse_bgp_message(&mut data, false, &AsnLength::Bits32).unwrap();
        let refresh = match &msg {
            BgpMessage::RouteRefresh(refresh) => refresh,
            _ => panic!("expected RouteRefresh, got {msg:?}"),
        };
        assert_eq!(refresh.afi, 99);
        assert_eq!(refresh.subtype, 1);
        assert_eq!(refresh.safi, 65);
        assert_eq!(refresh.data, vec![0xDE, 0xAD, 0xBE]);
        assert_eq!(refresh.afi(), None);
        assert_eq!(refresh.safi(), None);

        let encoded = msg.encode(AsnLength::Bits32).unwrap();
        assert_eq!(encoded, bytes);
    }

    #[test]
    fn test_parse_bgp_route_refresh_message_unknown_subtype() {
        // RFC 7313 defines subtypes 0 (normal), 1 (BoRR), and 2 (EoRR); other
        // values are unassigned. The parser retains an unknown subtype raw
        // instead of rejecting the message, so the record round-trips.
        let bytes = Bytes::from_static(&[
            0xFF, 0xFF, 0xFF, 0xFF, // marker
            0xFF, 0xFF, 0xFF, 0xFF, // marker
            0xFF, 0xFF, 0xFF, 0xFF, // marker
            0xFF, 0xFF, 0xFF, 0xFF, // marker
            0x00, 0x17, // length = 23
            0x05, // type = ROUTE-REFRESH
            0x00, 0x01, // AFI = 1 (IPv4)
            0x03, // subtype = 3 (unassigned)
            0x01, // SAFI = 1 (unicast)
        ]);
        let mut data = bytes.clone();
        let msg = parse_bgp_message(&mut data, false, &AsnLength::Bits32).unwrap();
        let refresh = match &msg {
            BgpMessage::RouteRefresh(refresh) => refresh,
            _ => panic!("expected RouteRefresh, got {msg:?}"),
        };
        assert_eq!(refresh.afi, 1);
        assert_eq!(refresh.subtype, 3);
        assert_eq!(refresh.safi, 1);
        assert!(refresh.data.is_empty());

        let encoded = msg.encode(AsnLength::Bits32).unwrap();
        assert_eq!(encoded, bytes);
    }

    #[test]
    fn test_parse_bgp_route_refresh_message_truncated() {
        // body shorter than the 4-byte fixed part must error, not panic
        let bytes = Bytes::from_static(&[
            0xFF, 0xFF, 0xFF, 0xFF, // marker
            0xFF, 0xFF, 0xFF, 0xFF, // marker
            0xFF, 0xFF, 0xFF, 0xFF, // marker
            0xFF, 0xFF, 0xFF, 0xFF, // marker
            0x00, 0x15, // length = 21 (only 2 body bytes)
            0x05, // type = ROUTE-REFRESH
            0x00, 0x01, // truncated body
        ]);
        let mut data = bytes.clone();
        assert!(parse_bgp_message(&mut data, false, &AsnLength::Bits32).is_err());
    }

    #[test]
    fn test_bgp_message_length_underflow_protection() {
        // Test that length values less than 19 are properly rejected
        // without causing arithmetic underflow
        for len in [0u16, 1, 18] {
            let bytes = Bytes::from(vec![
                0xFF,
                0xFF,
                0xFF,
                0xFF, // marker
                0xFF,
                0xFF,
                0xFF,
                0xFF, // marker
                0xFF,
                0xFF,
                0xFF,
                0xFF, // marker
                0xFF,
                0xFF,
                0xFF,
                0xFF, // marker
                (len >> 8) as u8,
                (len & 0xFF) as u8, // length field
                0x01,               // type = OPEN
            ]);
            let mut data = bytes.clone();
            let result = parse_bgp_message(&mut data, false, &AsnLength::Bits16);
            assert!(
                result.is_err(),
                "Length {} should be rejected as invalid",
                len
            );
        }
    }

    #[test]
    fn test_bgp_marker_encoding_rfc4271() {
        // Test that BgpMessage::encode produces correct RFC 4271 marker (all 0xFF)
        let msg = BgpMessage::KeepAlive;
        let encoded = msg.encode(AsnLength::Bits16).unwrap();

        // First 16 bytes should be all 0xFF
        assert_eq!(
            &encoded[..16],
            &[0xFF; 16],
            "BGP marker should be all 0xFF bytes"
        );
    }

    #[test]
    fn test_bgp_marker_validation() {
        // Test that message with valid marker (all 0xFF) parses correctly
        let valid_bytes = Bytes::from(vec![
            0xFF, 0xFF, 0xFF, 0xFF, // marker
            0xFF, 0xFF, 0xFF, 0xFF, // marker
            0xFF, 0xFF, 0xFF, 0xFF, // marker
            0xFF, 0xFF, 0xFF, 0xFF, // marker
            0x00, 0x13, // length = 19 (minimum)
            0x04, // type = KEEPALIVE
        ]);
        let mut data = valid_bytes.clone();
        let result = parse_bgp_message(&mut data, false, &AsnLength::Bits16);
        assert!(result.is_ok(), "Valid marker should parse successfully");

        // Test that message with invalid marker (all zeros) is handled
        // Parser should warn but still process (for MRT compatibility)
        let invalid_bytes = Bytes::from(vec![
            0x00, 0x00, 0x00, 0x00, // marker (invalid - should be 0xFF)
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x13, // length = 19
            0x04, // type = KEEPALIVE
        ]);
        let mut data = invalid_bytes.clone();
        // Should still parse (with warning) for compatibility
        let result = parse_bgp_message(&mut data, false, &AsnLength::Bits16);
        assert!(
            result.is_ok(),
            "Invalid marker should still parse (with warning)"
        );
    }

    #[test]
    fn test_keepalive_message_length_must_be_19() {
        // RFC 4271 section 4.4: a KEEPALIVE is the 19-octet header and nothing else.
        let keepalive = |length: u16, body_len: usize| {
            let mut bytes = BytesMut::new();
            bytes.put_slice(&[0xFF; 16]);
            bytes.put_u16(length);
            bytes.put_u8(BgpMessageType::KEEPALIVE as u8);
            bytes.put_slice(&vec![0u8; body_len]);
            bytes.freeze()
        };

        let mut data = keepalive(19, 0);
        assert_eq!(
            parse_bgp_message(&mut data, false, &AsnLength::Bits16).unwrap(),
            BgpMessage::KeepAlive
        );

        // A body is rejected instead of silently discarded, up to the old 4096-octet ceiling
        // and past it (RFC 8654 leaves KEEPALIVE out of extended messages).
        for (length, body_len) in [(20u16, 1usize), (30, 11), (4096, 4077), (4864, 4845)] {
            let mut data = keepalive(length, body_len);
            let err = parse_bgp_message(&mut data, false, &AsnLength::Bits16)
                .expect_err("KEEPALIVE longer than 19 octets must be rejected");
            match err {
                ParserError::ParseError(msg) => {
                    assert!(msg.contains("BGP KEEPALIVE message length"), "{msg}");
                    assert!(msg.contains("must be 19 bytes"), "{msg}");
                }
                other => panic!("expected ParseError, got {other:?}"),
            }
        }
    }

    #[test]
    fn test_attribute_length_overflow_protection() {
        // Test that large attribute length values are handled correctly
        // without causing overflow issues

        // Create a BGP UPDATE message with attribute_length that exceeds available data
        let update_bytes = Bytes::from(vec![
            0x00, 0x00, // withdrawn length = 0
            0xFF,
            0xFF, // attribute length = 65535 (largest u16, but not enough data)
                  // No actual attribute data follows
        ]);

        let result = parse_bgp_update_message(update_bytes, false, &AsnLength::Bits16);
        assert!(
            result.is_err(),
            "Should fail when attribute_length exceeds available data"
        );
        assert!(
            matches!(result, Err(ParserError::TruncatedMsg(_))),
            "Should fail with TruncatedMsg error"
        );

        // Test valid attribute length parsing
        let valid_update = Bytes::from(vec![
            0x00, 0x00, // withdrawn length = 0
            0x00,
            0x00, // attribute length = 0
                  // No attributes, valid empty UPDATE
        ]);
        let result = parse_bgp_update_message(valid_update, false, &AsnLength::Bits16);
        assert!(result.is_ok(), "Should parse valid empty UPDATE");
    }

    #[test]
    fn test_parse_bgp_notification_message() {
        let bytes = Bytes::from_static(&[
            0x01, // error code
            0x02, // error subcode
            0x00, 0x00, // data
        ]);
        let msg = parse_bgp_notification_message(bytes).unwrap();
        matches!(
            msg.error,
            BgpError::MessageHeaderError(MessageHeaderError::BAD_MESSAGE_LENGTH)
        );
        assert_eq!(msg.data, Bytes::from_static(&[0x00, 0x00]));
    }

    #[test]
    fn test_parse_bgp_notification_send_hold_timer_expired() {
        // RFC 9687 registers error code 8, Send Hold Timer Expired, with no subcodes.
        let bytes = Bytes::from_static(&[0x08, 0x00]);
        let msg = parse_bgp_notification_message(bytes).unwrap();
        assert_eq!(msg.error, BgpError::SendHoldTimerExpired(0));
        assert!(msg.data.is_empty());
        assert_eq!(msg.encode(), Bytes::from_static(&[0x08, 0x00]));
    }

    #[test]
    fn test_encode_bgp_notification_messsage() {
        let msg = BgpNotificationMessage {
            error: BgpError::MessageHeaderError(MessageHeaderError::BAD_MESSAGE_LENGTH),
            data: vec![0x00, 0x00],
        };
        let bytes = msg.encode();
        assert_eq!(bytes, Bytes::from_static(&[0x01, 0x02, 0x00, 0x00]));
    }

    #[test]
    fn test_parse_bgp_open_message() {
        let bytes = Bytes::from_static(&[
            0x04, // version
            0x00, 0x01, // asn
            0x00, 0xb4, // hold time
            0xc0, 0x00, 0x02, 0x01, // sender ip
            0x00, // opt params length
        ]);
        let msg = parse_bgp_open_message(&mut bytes.clone()).unwrap();
        assert_eq!(msg.version, 4);
        assert_eq!(msg.asn, Asn::new_16bit(1));
        assert_eq!(msg.hold_time, 180);
        assert_eq!(msg.bgp_identifier, Ipv4Addr::new(192, 0, 2, 1));
        assert!(!msg.extended_length);
        assert_eq!(msg.opt_params.len(), 0);
    }

    #[test]
    fn test_encode_bgp_open_message() {
        let msg = BgpOpenMessage {
            version: 4,
            asn: Asn::new_16bit(1),
            hold_time: 180,
            bgp_identifier: Ipv4Addr::new(192, 0, 2, 1),
            extended_length: false,
            opt_params: vec![],
        };
        let bytes = msg.encode().unwrap();
        assert_eq!(
            bytes,
            Bytes::from_static(&[
                0x04, // version
                0x00, 0x01, // asn
                0x00, 0xb4, // hold time
                0xc0, 0x00, 0x02, 0x01, // sender ip
                0x00, // opt params length
            ])
        );
    }

    #[test]
    fn test_bgp_open_wire_fixtures_round_trip_byte_identically() {
        // test vectors from sessions with RIS RRC00
        let fixtures = [
            (
                "no optional parameters",
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF001D01",
                "048826005A02380BFE00",
                0x00,
            ),
            (
                "two capability parameters",
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF002501",
                "045BA0005A66433801080202800002020200",
                0x08,
            ),
            (
                "five capability parameters",
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF003901",
                "04947100B4CBD0B16E1C02060104000200010202800002020200020246000206410400009471",
                0x1C,
            ),
            (
                "one 22-byte capability parameter",
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF003501",
                "045BA000F05D9FBB0118021601040001000102004002007841040003215C46004700",
                0x18,
            ),
            (
                "one 26-byte capability parameter",
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF003901",
                "045BA0012CB901A6321C021A0104000100010200400600780001010041040003167D46004700",
                0x1C,
            ),
        ];

        for (name, header, body, expected_opt_params_len) in fixtures {
            let wire = Bytes::from(hex::decode(format!("{header}{body}")).unwrap());
            assert_eq!(wire[28], expected_opt_params_len, "{name}");

            let mut input = wire.clone();
            let parsed =
                parse_bgp_message(&mut input, false, &AsnLength::Bits16).unwrap_or_else(|error| {
                    panic!("failed to parse {name}: {error}");
                });
            let encoded = parsed.encode(AsnLength::Bits16).unwrap();

            assert_eq!(encoded, wire, "{name}");
        }
    }

    #[test]
    fn test_bgp_open_encoding_recomputes_parameter_lengths() {
        let msg = BgpOpenMessage {
            version: 4,
            asn: Asn::new_16bit(64512),
            hold_time: 90,
            bgp_identifier: Ipv4Addr::new(192, 0, 2, 1),
            extended_length: false,
            opt_params: vec![OptParam {
                param_type: 254,
                param_value: ParamValue::Raw(vec![0xAA, 0xBB, 0xCC]),
            }],
        };

        let encoded = msg.encode().unwrap();

        assert_eq!(encoded[9], 5);
        assert_eq!(&encoded[10..], &[254, 3, 0xAA, 0xBB, 0xCC]);
        let parsed = parse_bgp_open_message(&mut encoded.clone()).unwrap();
        assert_eq!(parsed.encode().unwrap(), encoded);
    }

    #[test]
    fn test_bgp_open_encoding_rejects_oversized_add_path_capability() {
        use crate::models::capabilities::{AddPathAddressFamily, AddPathSendReceive};

        let address_family = AddPathAddressFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            send_receive: AddPathSendReceive::SendReceive,
        };
        let msg = BgpOpenMessage {
            version: 4,
            asn: Asn::new_16bit(64512),
            hold_time: 90,
            bgp_identifier: Ipv4Addr::new(192, 0, 2, 1),
            extended_length: false,
            opt_params: vec![OptParam {
                param_type: 2,
                param_value: ParamValue::Capacities(vec![Capability {
                    ty: BgpCapabilityType::ADD_PATH_CAPABILITY,
                    value: CapabilityValue::AddPath(AddPathCapability::new(vec![
                        address_family;
                        64
                    ])),
                }]),
            }],
        };

        let err = msg.encode().unwrap_err();
        assert_eq!(
            err,
            EncodingError::ValueTooLarge {
                field: "BGP capability value length",
                actual: 256,
                max: 255
            }
        );
    }

    #[test]
    fn test_bgp_open_forced_extended_parameter_encoding() {
        let msg = BgpOpenMessage {
            version: 4,
            asn: Asn::new_16bit(64512),
            hold_time: 90,
            bgp_identifier: Ipv4Addr::new(192, 0, 2, 1),
            extended_length: true,
            opt_params: vec![OptParam {
                param_type: 254,
                param_value: ParamValue::Raw(vec![0xAA, 0xBB]),
            }],
        };

        let encoded = msg.encode().unwrap();

        assert_eq!(
            &encoded[9..],
            &[0xFF, 0xFF, 0x00, 0x05, 254, 0x00, 0x02, 0xAA, 0xBB]
        );
        let parsed = parse_bgp_open_message(&mut encoded.clone()).unwrap();
        assert!(parsed.extended_length);
        assert_eq!(parsed.encode().unwrap(), encoded);
    }

    #[test]
    fn test_bgp_open_automatically_uses_extended_parameter_encoding() {
        let msg = BgpOpenMessage {
            version: 4,
            asn: Asn::new_16bit(64512),
            hold_time: 90,
            bgp_identifier: Ipv4Addr::new(192, 0, 2, 1),
            extended_length: false,
            opt_params: vec![OptParam {
                param_type: 254,
                param_value: ParamValue::Raw(vec![0xAA; 256]),
            }],
        };

        let encoded = msg.encode().unwrap();

        assert_eq!(encoded.len(), 272);
        assert_eq!(&encoded[9..16], &[0xFF, 0xFF, 0x01, 0x03, 254, 0x01, 0x00]);
        let parsed = parse_bgp_open_message(&mut encoded.clone()).unwrap();
        assert!(parsed.extended_length);
        assert_eq!(parsed.encode().unwrap(), encoded);
    }

    #[test]
    fn test_encode_bgp_notification_message() {
        let bgp_message = BgpMessage::Notification(BgpNotificationMessage {
            error: BgpError::MessageHeaderError(MessageHeaderError::BAD_MESSAGE_LENGTH),
            data: vec![0x00, 0x00],
        });
        let bytes = bgp_message.encode(AsnLength::Bits16).unwrap();
        // RFC 4271: Marker is 16 bytes of 0xFF
        assert_eq!(
            bytes,
            Bytes::from_static(&[
                0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // marker (8 bytes)
                0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // marker (8 bytes)
                0x00, 0x17, // length = 23 (16 marker + 2 len + 1 type + 4 msg)
                0x03, // type = NOTIFICATION
                0x01, 0x02, // error code, subcode
                0x00, 0x00 // data
            ])
        );
    }

    #[test]
    fn test_bgp_message_from_bgp_update_message() {
        let msg = BgpMessage::from(BgpUpdateMessage::default());
        assert!(matches!(msg, BgpMessage::Update(_)));
    }

    #[test]
    fn test_parse_bgp_open_message_with_extended_next_hop_capability() {
        use crate::models::{Afi, Safi};

        // BGP OPEN message with Extended Next Hop capability - RFC 8950, Section 3
        // Version=4, ASN=65001, HoldTime=180, BGP-ID=192.0.2.1
        // One capability: Extended Next Hop (type=5) with two entries:
        // 1) IPv4 Unicast (AFI=1, SAFI=1) can use IPv6 NextHop (AFI=2)
        // 2) IPv4 MPLS VPN (AFI=1, SAFI=128) can use IPv6 NextHop (AFI=2)
        let bytes = Bytes::from(vec![
            0x04, // version
            0xfd, 0xe9, // asn = 65001
            0x00, 0xb4, // hold time = 180
            0xc0, 0x00, 0x02, 0x01, // sender ip = 192.0.2.1
            0x10, // opt params length = 16
            0x02, // param type = 2 (capability)
            0x0e, // param length = 14
            0x05, // capability type = 5 (Extended Next Hop)
            0x0c, // capability length = 12 (2 entries * 6 bytes each)
            0x00, 0x01, // NLRI AFI = 1 (IPv4)
            0x00, 0x01, // NLRI SAFI = 1 (Unicast)
            0x00, 0x02, // NextHop AFI = 2 (IPv6)
            0x00, 0x01, // NLRI AFI = 1 (IPv4) - second entry
            0x00, 0x80, // NLRI SAFI = 128 (MPLS VPN)
            0x00, 0x02, // NextHop AFI = 2 (IPv6)
        ]);

        let msg = parse_bgp_open_message(&mut bytes.clone()).unwrap();
        assert_eq!(msg.version, 4);
        assert_eq!(msg.asn, Asn::new_16bit(65001));
        assert_eq!(msg.hold_time, 180);
        assert_eq!(msg.bgp_identifier, Ipv4Addr::new(192, 0, 2, 1));
        assert!(!msg.extended_length);
        assert_eq!(msg.opt_params.len(), 1);

        // Check the capability
        if let ParamValue::Capacities(cap) = &msg.opt_params[0].param_value {
            assert_eq!(cap[0].ty, BgpCapabilityType::EXTENDED_NEXT_HOP_ENCODING);

            if let CapabilityValue::ExtendedNextHop(enh_cap) = &cap[0].value {
                assert_eq!(enh_cap.entries.len(), 2);

                // Check first entry: IPv4 Unicast can use IPv6 NextHop
                let entry1 = &enh_cap.entries[0];
                assert_eq!(entry1.nlri_afi, Afi::Ipv4);
                assert_eq!(entry1.nlri_safi, Safi::Unicast);
                assert_eq!(entry1.nexthop_afi, Afi::Ipv6);

                // Check second entry: IPv4 MPLS VPN can use IPv6 NextHop
                let entry2 = &enh_cap.entries[1];
                assert_eq!(entry2.nlri_afi, Afi::Ipv4);
                assert_eq!(entry2.nlri_safi, Safi::MplsVpn);
                assert_eq!(entry2.nexthop_afi, Afi::Ipv6);

                // Test functionality
                assert!(enh_cap.supports(Afi::Ipv4, Safi::Unicast, Afi::Ipv6));
                assert!(enh_cap.supports(Afi::Ipv4, Safi::MplsVpn, Afi::Ipv6));
                assert!(!enh_cap.supports(Afi::Ipv4, Safi::Multicast, Afi::Ipv6));
            } else {
                panic!("Expected ExtendedNextHop capability value");
            }
        } else {
            panic!("Expected capability parameter");
        }
    }

    #[test]
    fn test_rfc8654_extended_message_length_validation() {
        // Test valid extended UPDATE message (within 65535 limit)
        let bytes = Bytes::from_static(&[
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x13, 0x00, // length = 4864 (0x1300) (extended message)
            0x02, // type = UPDATE
            0x00, 0x00, // withdrawn length = 0
            0x00,
            0x00, // path attribute length = 0
                  // No NLRI data needed for this test
        ]);
        let mut data = bytes.clone();
        // This should succeed because UPDATE messages can be extended
        assert!(parse_bgp_message(&mut data, false, &AsnLength::Bits16).is_ok());

        // Test OPEN message exceeding 4096 bytes (should fail)
        let bytes = Bytes::from_static(&[
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x13, 0x00, // length = 4864 (0x1300) (exceeds 4096 for OPEN)
            0x01, // type = OPEN
        ]);
        let mut data = bytes.clone();
        let result = parse_bgp_message(&mut data, false, &AsnLength::Bits16);
        assert!(result.is_err());
        if let Err(ParserError::ParseError(msg)) = result {
            assert!(msg.contains("BGP OPEN message length"));
            assert!(msg.contains("4096 bytes"));
        }

        // Test KEEPALIVE message longer than 19 octets (should fail)
        let bytes = Bytes::from_static(&[
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x13, 0x00, // length = 4864 (0x1300) (exceeds 19 for KEEPALIVE)
            0x04, // type = KEEPALIVE
        ]);
        let mut data = bytes.clone();
        let result = parse_bgp_message(&mut data, false, &AsnLength::Bits16);
        assert!(result.is_err());
        if let Err(ParserError::ParseError(msg)) = result {
            assert!(msg.contains("BGP KEEPALIVE message length"));
            assert!(msg.contains("must be 19 bytes"));
        }

        // Test message exceeding 65535 bytes (maximum allowed)
        let bytes = Bytes::from_static(&[
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0xFF, 0xFF, // length = 65535 (0xFFFF) (maximum allowed)
            0x02, // type = UPDATE
        ]);
        let mut data = bytes.clone();
        // This might fail due to insufficient data, but should not fail on length validation
        let result = parse_bgp_message(&mut data, false, &AsnLength::Bits16);
        if let Err(ParserError::ParseError(msg)) = result {
            // Should not be a length validation error
            assert!(!msg.contains("invalid BGP message length"));
        }
    }

    #[test]
    fn test_bgp_extended_message_capability_parsing() {
        use crate::models::CapabilityValue;

        // Test BGP OPEN message with Extended Message capability (capability code 6)
        let bytes = Bytes::from(vec![
            0x04, // version
            0x00, 0x01, // asn
            0x00, 0xb4, // hold time
            0xc0, 0x00, 0x02, 0x01, // sender ip
            0x04, // opt params length = 4
            0x02, // param type = 2 (capability)
            0x02, // param length = 2
            0x06, // capability type = 6 (Extended Message)
            0x00, // capability length = 0 (no parameters)
        ]);

        let msg = parse_bgp_open_message(&mut bytes.clone()).unwrap();
        assert_eq!(msg.version, 4);
        assert_eq!(msg.asn, Asn::new_16bit(1));
        assert_eq!(msg.opt_params.len(), 1);

        // Check that we have the extended message capability
        if let ParamValue::Capacities(cap) = &msg.opt_params[0].param_value {
            assert_eq!(cap[0].ty, BgpCapabilityType::BGP_EXTENDED_MESSAGE);
            if let CapabilityValue::BgpExtendedMessage(_) = &cap[0].value {
                // Extended Message capability should have no parameters
            } else {
                panic!("Expected BgpExtendedMessage capability value");
            }
        } else {
            panic!("Expected capability parameter");
        }
    }

    #[test]
    fn test_rfc8654_edge_cases() {
        // Test NOTIFICATION message with extended length (should be allowed)
        let bytes = Bytes::from_static(&[
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x20, 0x00, // length = 8192 (extended NOTIFICATION message)
            0x03, // type = NOTIFICATION
            0x06, // error code (Cease)
            0x00, // error subcode
                  // Additional data would go here
        ]);
        let mut data = bytes.clone();
        // This should succeed because NOTIFICATION messages can be extended
        let result = parse_bgp_message(&mut data, false, &AsnLength::Bits16);
        // May fail due to insufficient data, but not due to length validation
        if let Err(ParserError::ParseError(msg)) = result {
            assert!(!msg.contains("invalid BGP message length"));
            assert!(!msg.contains("exceeds maximum allowed 4096 bytes"));
        }

        // Test message exactly at 4096 bytes for OPEN (should be allowed)
        let open_data = vec![
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x10, 0x00, // length = 4096 (exactly at limit for OPEN)
            0x01, // type = OPEN
        ];
        let bytes = Bytes::from(open_data);
        let mut data = bytes.clone();
        let result = parse_bgp_message(&mut data, false, &AsnLength::Bits16);
        // Should not fail on length validation (may fail on parsing due to insufficient data)
        if let Err(ParserError::ParseError(msg)) = result {
            assert!(!msg.contains("exceeds maximum allowed 4096 bytes"));
        }

        // Test message exactly at 65535 bytes for UPDATE (should be allowed)
        let bytes = Bytes::from_static(&[
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0xFF, 0xFF, // length = 65535 (0xFFFF) (maximum allowed)
            0x02, // type = UPDATE
        ]);
        let mut data = bytes.clone();
        let result = parse_bgp_message(&mut data, false, &AsnLength::Bits16);
        // Should not fail on length validation
        if let Err(ParserError::ParseError(msg)) = result {
            assert!(!msg.contains("invalid BGP message length"));
        }
    }

    #[test]
    fn test_rfc8654_capability_encoding_path() {
        use crate::models::capabilities::BgpExtendedMessageCapability;

        // Test that the encoding path for BgpExtendedMessage capability is covered
        // This specifically tests the line: CapabilityValue::BgpExtendedMessage(bem) => bem.encode().unwrap()
        let capability_value =
            CapabilityValue::BgpExtendedMessage(BgpExtendedMessageCapability::new());
        let capability = Capability {
            ty: BgpCapabilityType::BGP_EXTENDED_MESSAGE,
            value: capability_value,
        };

        let opt_param = OptParam {
            param_type: 2, // capability
            param_value: ParamValue::Capacities(vec![capability]),
        };

        let msg = BgpOpenMessage {
            version: 4,
            asn: Asn::new_16bit(65001),
            hold_time: 180,
            bgp_identifier: Ipv4Addr::new(192, 0, 2, 1),
            extended_length: false,
            opt_params: vec![opt_param],
        };

        // This will exercise the encoding path we need to test
        let encoded = msg.encode().unwrap();
        assert!(!encoded.is_empty());

        // Verify we can parse it back (exercises the parsing path too)
        let parsed = parse_bgp_open_message(&mut encoded.clone()).unwrap();
        assert_eq!(parsed.opt_params.len(), 1);
        if let ParamValue::Capacities(cap) = &parsed.opt_params[0].param_value {
            assert_eq!(cap[0].ty, BgpCapabilityType::BGP_EXTENDED_MESSAGE);
        }
    }

    #[test]
    fn test_rfc8654_error_message_formatting() {
        // Test the error message formatting paths that include message type names
        // This tests the match arms for OPEN and KEEPALIVE in error messages

        // Test OPEN message error path
        let bytes = Bytes::from_static(&[
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x20, 0x01, // length = 8193 (exceeds 4096 for OPEN)
            0x01, // type = OPEN
        ]);
        let mut data = bytes.clone();
        let result = parse_bgp_message(&mut data, false, &AsnLength::Bits16);
        assert!(result.is_err());
        if let Err(ParserError::ParseError(msg)) = result {
            assert!(msg.contains("BGP OPEN message length"));
            assert!(msg.contains("exceeds maximum allowed 4096 bytes"));
        }

        // Test KEEPALIVE message error path
        let bytes = Bytes::from_static(&[
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x00, 0x00, 0x00, 0x00, // marker
            0x20, 0x01, // length = 8193 (exceeds 19 for KEEPALIVE)
            0x04, // type = KEEPALIVE
        ]);
        let mut data = bytes.clone();
        let result = parse_bgp_message(&mut data, false, &AsnLength::Bits16);
        assert!(result.is_err());
        if let Err(ParserError::ParseError(msg)) = result {
            assert!(msg.contains("BGP KEEPALIVE message length"));
            assert!(msg.contains("must be 19 bytes"));
        }
    }

    #[test]
    fn test_encode_bgp_open_message_with_extended_message_capability() {
        use crate::models::capabilities::BgpExtendedMessageCapability;

        // Create Extended Message capability
        let extended_msg_capability = BgpExtendedMessageCapability::new();

        let msg = BgpOpenMessage {
            version: 4,
            asn: Asn::new_16bit(65001),
            hold_time: 180,
            bgp_identifier: Ipv4Addr::new(192, 0, 2, 1),
            extended_length: false,
            opt_params: vec![OptParam {
                param_type: 2, // capability
                param_value: ParamValue::Capacities(vec![Capability {
                    ty: BgpCapabilityType::BGP_EXTENDED_MESSAGE,
                    value: CapabilityValue::BgpExtendedMessage(extended_msg_capability),
                }]),
            }],
        };

        let encoded = msg.encode().unwrap();

        // Parse the encoded message back and verify it matches
        let parsed = parse_bgp_open_message(&mut encoded.clone()).unwrap();
        assert_eq!(parsed.version, msg.version);
        assert_eq!(parsed.asn, msg.asn);
        assert_eq!(parsed.hold_time, msg.hold_time);
        assert_eq!(parsed.bgp_identifier, msg.bgp_identifier);
        assert_eq!(parsed.opt_params.len(), 1);

        // Verify the capability was encoded and parsed correctly
        if let ParamValue::Capacities(cap) = &parsed.opt_params[0].param_value {
            assert_eq!(cap[0].ty, BgpCapabilityType::BGP_EXTENDED_MESSAGE);
            if let CapabilityValue::BgpExtendedMessage(_) = &cap[0].value {
                // Extended Message capability should have no parameters
            } else {
                panic!("Expected BgpExtendedMessage capability value after round trip");
            }
        } else {
            panic!("Expected capability parameter after round trip");
        }
    }

    #[test]
    fn test_encode_bgp_open_message_with_extended_next_hop_capability() {
        use crate::models::capabilities::{ExtendedNextHopCapability, ExtendedNextHopEntry};
        use crate::models::{Afi, Safi};

        // Create Extended Next Hop capability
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
        let enh_capability = ExtendedNextHopCapability::new(entries);

        let msg = BgpOpenMessage {
            version: 4,
            asn: Asn::new_16bit(65001),
            hold_time: 180,
            bgp_identifier: Ipv4Addr::new(192, 0, 2, 1),
            extended_length: false,
            opt_params: vec![OptParam {
                param_type: 2, // capability
                param_value: ParamValue::Capacities(vec![Capability {
                    ty: BgpCapabilityType::EXTENDED_NEXT_HOP_ENCODING,
                    value: CapabilityValue::ExtendedNextHop(enh_capability),
                }]),
            }],
        };

        let encoded = msg.encode().unwrap();

        // Parse the encoded message back and verify it matches
        let parsed = parse_bgp_open_message(&mut encoded.clone()).unwrap();
        assert_eq!(parsed.version, msg.version);
        assert_eq!(parsed.asn, msg.asn);
        assert_eq!(parsed.hold_time, msg.hold_time);
        assert_eq!(parsed.bgp_identifier, msg.bgp_identifier);
        assert_eq!(parsed.extended_length, msg.extended_length);
        assert_eq!(parsed.opt_params.len(), 1);

        // Verify the capability was encoded and parsed correctly
        if let ParamValue::Capacities(cap) = &parsed.opt_params[0].param_value {
            assert_eq!(cap[0].ty, BgpCapabilityType::EXTENDED_NEXT_HOP_ENCODING);
            if let CapabilityValue::ExtendedNextHop(enh_cap) = &cap[0].value {
                assert_eq!(enh_cap.entries.len(), 2);
                assert!(enh_cap.supports(Afi::Ipv4, Safi::Unicast, Afi::Ipv6));
                assert!(enh_cap.supports(Afi::Ipv4, Safi::MplsVpn, Afi::Ipv6));
            } else {
                panic!("Expected ExtendedNextHop capability value after round trip");
            }
        } else {
            panic!("Expected capability parameter after round trip");
        }
    }

    #[test]
    fn test_parse_bgp_open_message_with_multiple_capabilities() {
        // Create a BGP OPEN message with multiple capabilities in a single optional parameter
        // This tests RFC 5492 support for multiple capabilities per parameter

        // Build capabilities: Extended Message, Route Refresh, and 4-octet AS
        let extended_msg_cap = Capability {
            ty: BgpCapabilityType::BGP_EXTENDED_MESSAGE,
            value: CapabilityValue::BgpExtendedMessage(BgpExtendedMessageCapability {}),
        };

        let route_refresh_cap = Capability {
            ty: BgpCapabilityType::ROUTE_REFRESH_CAPABILITY_FOR_BGP_4,
            value: CapabilityValue::RouteRefresh(RouteRefreshCapability {}),
        };

        let four_octet_as_cap = Capability {
            ty: BgpCapabilityType::SUPPORT_FOR_4_OCTET_AS_NUMBER_CAPABILITY,
            value: CapabilityValue::FourOctetAs(FourOctetAsCapability { asn: 65536 }),
        };

        // Create OPEN message with all three capabilities in one parameter
        let msg = BgpOpenMessage {
            version: 4,
            asn: Asn::new_32bit(65000),
            hold_time: 180,
            bgp_identifier: "10.0.0.1".parse().unwrap(),
            extended_length: false,
            opt_params: vec![OptParam {
                param_type: 2, // capability
                param_value: ParamValue::Capacities(vec![
                    extended_msg_cap,
                    route_refresh_cap,
                    four_octet_as_cap,
                ]),
            }],
        };

        // Encode the message
        let encoded = msg.encode().unwrap();

        // Parse it back
        let mut encoded_bytes = encoded.clone();
        let parsed = parse_bgp_open_message(&mut encoded_bytes).unwrap();

        // Verify basic fields
        assert_eq!(parsed.version, 4);
        assert_eq!(parsed.asn, Asn::new_32bit(65000));
        assert_eq!(parsed.hold_time, 180);
        assert_eq!(
            parsed.bgp_identifier,
            "10.0.0.1".parse::<std::net::Ipv4Addr>().unwrap()
        );
        assert_eq!(parsed.opt_params.len(), 1);

        // Verify we have all three capabilities
        if let ParamValue::Capacities(caps) = &parsed.opt_params[0].param_value {
            assert_eq!(caps.len(), 3, "Should have 3 capabilities");

            // Check first capability: Extended Message
            assert_eq!(caps[0].ty, BgpCapabilityType::BGP_EXTENDED_MESSAGE);
            assert!(matches!(
                caps[0].value,
                CapabilityValue::BgpExtendedMessage(_)
            ));

            // Check second capability: Route Refresh
            assert_eq!(
                caps[1].ty,
                BgpCapabilityType::ROUTE_REFRESH_CAPABILITY_FOR_BGP_4
            );
            assert!(matches!(caps[1].value, CapabilityValue::RouteRefresh(_)));

            // Check third capability: 4-octet AS
            assert_eq!(
                caps[2].ty,
                BgpCapabilityType::SUPPORT_FOR_4_OCTET_AS_NUMBER_CAPABILITY
            );
            if let CapabilityValue::FourOctetAs(foa) = &caps[2].value {
                assert_eq!(foa.asn, 65536);
            } else {
                panic!("Expected FourOctetAs capability value");
            }
        } else {
            panic!("Expected Capacities parameter");
        }
    }

    #[test]
    fn test_parse_bgp_open_message_with_multiple_capability_parameters() {
        // Test parsing OPEN message with multiple optional parameters, each containing capabilities
        // This is less common but still valid per RFC 5492

        let msg = BgpOpenMessage {
            version: 4,
            asn: Asn::new_32bit(65001),
            hold_time: 90,
            bgp_identifier: "192.168.1.1".parse().unwrap(),
            extended_length: false,
            opt_params: vec![
                OptParam {
                    param_type: 2, // capability
                    param_value: ParamValue::Capacities(vec![Capability {
                        ty: BgpCapabilityType::BGP_EXTENDED_MESSAGE,
                        value: CapabilityValue::BgpExtendedMessage(BgpExtendedMessageCapability {}),
                    }]),
                },
                OptParam {
                    param_type: 2, // capability
                    param_value: ParamValue::Capacities(vec![Capability {
                        ty: BgpCapabilityType::SUPPORT_FOR_4_OCTET_AS_NUMBER_CAPABILITY,
                        value: CapabilityValue::FourOctetAs(FourOctetAsCapability {
                            asn: 4200000000,
                        }),
                    }]),
                },
            ],
        };

        // Encode and parse back
        let encoded = msg.encode().unwrap();
        let mut encoded_bytes = encoded.clone();
        let parsed = parse_bgp_open_message(&mut encoded_bytes).unwrap();

        // Verify we have 2 optional parameters
        assert_eq!(parsed.opt_params.len(), 2);

        // Check first parameter
        if let ParamValue::Capacities(caps) = &parsed.opt_params[0].param_value {
            assert_eq!(caps.len(), 1);
            assert_eq!(caps[0].ty, BgpCapabilityType::BGP_EXTENDED_MESSAGE);
        } else {
            panic!("Expected Capacities in first parameter");
        }

        // Check second parameter
        if let ParamValue::Capacities(caps) = &parsed.opt_params[1].param_value {
            assert_eq!(caps.len(), 1);
            assert_eq!(
                caps[0].ty,
                BgpCapabilityType::SUPPORT_FOR_4_OCTET_AS_NUMBER_CAPABILITY
            );
            if let CapabilityValue::FourOctetAs(foa) = &caps[0].value {
                assert_eq!(foa.asn, 4200000000);
            }
        } else {
            panic!("Expected Capacities in second parameter");
        }
    }

    #[test]
    fn test_parse_bgp_update_message_keeps_withdrawals_starting_with_default_route() {
        // Withdrawn routes 0.0.0.0/0, 1.0.0.0/24, 1.0.4.0/24, no attributes, no announced NLRI.
        // A leading default route must not be read as an ADD-PATH path identifier (#360).
        let withdrawn: &[u8] = &[
            0x00, // 0.0.0.0/0
            0x18, 0x01, 0x00, 0x00, // 1.0.0.0/24
            0x18, 0x01, 0x00, 0x04, // 1.0.4.0/24
        ];
        let mut buf = BytesMut::new();
        buf.put_u16(withdrawn.len() as u16);
        buf.put_slice(withdrawn);
        buf.put_u16(0);

        let msg = parse_bgp_update_message(buf.freeze(), false, &AsnLength::Bits32).unwrap();
        let got: Vec<String> = msg
            .withdrawn_prefixes
            .iter()
            .map(|p| p.prefix.to_string())
            .collect();
        assert_eq!(got, vec!["0.0.0.0/0", "1.0.0.0/24", "1.0.4.0/24"]);
        assert!(msg.withdrawn_prefixes.iter().all(|p| p.path_id.is_none()));
        assert!(msg.attributes.validation_warnings().is_empty());
    }
}
