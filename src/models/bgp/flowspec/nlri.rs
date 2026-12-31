use super::*;
use crate::error::{check_max, BgpValidationWarning, EncodingError};
use crate::models::{Afi, NetworkPrefix, RouteDistinguisher, Safi};
use ipnet::IpNet;
use std::net::Ipv6Addr;

#[cfg(test)]
use std::str::FromStr;

/// One decoded Flow-Spec NLRI entry.
///
/// `consumed` counts the length field and the NLRI value, so a caller can
/// walk a sequence of entries in the MP_REACH/MP_UNREACH NLRI section.
/// `warnings` carries the SHOULD-level findings from decoding the entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowSpecDecodedNlri {
    pub nlri: FlowSpecNlri,
    pub consumed: usize,
    pub warnings: Vec<BgpValidationWarning>,
}

/// Parse Flow-Spec NLRI from byte data according to RFC 8955/8956
///
/// Decodes one IPv4 Flow-Spec (AFI 1, SAFI 133) NLRI entry. Use
/// [`parse_flowspec_nlri_for_family`] when the AFI/SAFI are known from the
/// carrying attribute; AFI 2 selects the RFC 8956 IPv6 prefix components and
/// SAFI 134 reads the leading Route Distinguisher.
pub fn parse_flowspec_nlri(data: &[u8]) -> Result<FlowSpecNlri, FlowSpecError> {
    parse_flowspec_nlri_for_family(data, Afi::Ipv4, Safi::FlowSpec).map(|decoded| decoded.nlri)
}

/// Parse one Flow-Spec NLRI entry for the given AFI and SAFI.
///
/// The entry starts with the 1- or 2-octet length field (RFC 8955 §4.1) and
/// the components are confined to the declared length. SAFI 134 (RFC 8955 §8)
/// carries an 8-octet Route Distinguisher ahead of the components and includes
/// it in the length. AFI 2 decodes types 1 and 2 with the RFC 8956 §3.1
/// length + offset + pattern layout.
pub fn parse_flowspec_nlri_for_family(
    data: &[u8],
    afi: Afi,
    safi: Safi,
) -> Result<FlowSpecDecodedNlri, FlowSpecError> {
    parse_flowspec_nlri_for_family_with_path(data, afi, safi, false)
}

/// Parse one Flow-Spec NLRI entry with optional ADD-PATH (RFC 7911).
///
/// With `add_path` the entry starts with a 4-octet Path Identifier ahead of
/// the Flow-Spec length field; `consumed` includes the Path Identifier.
pub fn parse_flowspec_nlri_for_family_with_path(
    data: &[u8],
    afi: Afi,
    safi: Safi,
    add_path: bool,
) -> Result<FlowSpecDecodedNlri, FlowSpecError> {
    let (path_id, entry) = if add_path {
        if data.len() < 4 {
            return Err(FlowSpecError::InsufficientData);
        }
        let mut id = [0u8; 4];
        id.copy_from_slice(&data[..4]);
        (Some(u32::from_be_bytes(id)), &data[4..])
    } else {
        (None, data)
    };
    let mut offset = 0;
    let length = parse_length(entry, &mut offset)?;

    let end_offset = offset
        .checked_add(length as usize)
        .ok_or(FlowSpecError::InsufficientData)?;
    if end_offset > entry.len() {
        return Err(FlowSpecError::InsufficientData);
    }

    let value = &entry[offset..end_offset];
    let (route_distinguisher, components_value) = if safi == Safi::FlowSpecL3Vpn {
        if value.len() < 8 {
            return Err(FlowSpecError::InsufficientData);
        }
        let mut rd = [0u8; 8];
        rd.copy_from_slice(&value[..8]);
        (Some(RouteDistinguisher(rd)), &value[8..])
    } else {
        (None, value)
    };

    if components_value.is_empty() {
        return Err(FlowSpecError::EmptyComponents);
    }

    let mut warnings = Vec::new();
    let mut components = Vec::new();
    let mut value_offset = 0usize;
    let mut last_type = 0u8;

    while value_offset < components_value.len() {
        let component_type = components_value[value_offset];
        value_offset += 1;

        // Verify ordering: components MUST follow strict increasing type order
        // and a type MAY appear at most once (RFC 8955 §4.2).
        if component_type <= last_type {
            return Err(FlowSpecError::InvalidComponentOrder {
                expected_greater_than: last_type,
                found: component_type,
            });
        }
        last_type = component_type;

        let component = match component_type {
            1 => parse_destination_prefix(components_value, &mut value_offset, afi)?,
            2 => parse_source_prefix(components_value, &mut value_offset, afi)?,
            3 => {
                let operators = parse_numeric_operators(components_value, &mut value_offset)?;
                record_non_recommended_length(3, afi, safi, &operators, &mut warnings);
                FlowSpecComponent::IpProtocol(operators)
            }
            4 => {
                let operators = parse_numeric_operators(components_value, &mut value_offset)?;
                record_non_recommended_length(4, afi, safi, &operators, &mut warnings);
                FlowSpecComponent::Port(operators)
            }
            5 => {
                let operators = parse_numeric_operators(components_value, &mut value_offset)?;
                record_non_recommended_length(5, afi, safi, &operators, &mut warnings);
                FlowSpecComponent::DestinationPort(operators)
            }
            6 => {
                let operators = parse_numeric_operators(components_value, &mut value_offset)?;
                record_non_recommended_length(6, afi, safi, &operators, &mut warnings);
                FlowSpecComponent::SourcePort(operators)
            }
            7 => {
                let operators = parse_numeric_operators(components_value, &mut value_offset)?;
                record_non_recommended_length(7, afi, safi, &operators, &mut warnings);
                FlowSpecComponent::IcmpType(operators)
            }
            8 => {
                let operators = parse_numeric_operators(components_value, &mut value_offset)?;
                record_non_recommended_length(8, afi, safi, &operators, &mut warnings);
                FlowSpecComponent::IcmpCode(operators)
            }
            9 => parse_tcp_flags(components_value, &mut value_offset)?,
            10 => {
                let operators = parse_numeric_operators(components_value, &mut value_offset)?;
                record_non_recommended_length(10, afi, safi, &operators, &mut warnings);
                FlowSpecComponent::PacketLength(operators)
            }
            11 => parse_dscp(components_value, &mut value_offset)?,
            12 => parse_fragment(components_value, &mut value_offset, afi)?,
            13 => {
                // RFC 8955 §4.2/§11: type 13 (Flow Label) is assigned for IPv6
                // (RFC 8956) only and unassigned in IPv4 Flow-Spec.
                if afi != Afi::Ipv6 {
                    return Err(FlowSpecError::InvalidComponentType(13));
                }
                let operators = parse_numeric_operators(components_value, &mut value_offset)?;
                record_non_recommended_length(13, afi, safi, &operators, &mut warnings);
                FlowSpecComponent::FlowLabel(operators)
            }
            _ => return Err(FlowSpecError::InvalidComponentType(component_type)),
        };

        components.push(component);
    }

    Ok(FlowSpecDecodedNlri {
        nlri: FlowSpecNlri {
            route_distinguisher,
            path_id,
            components,
        },
        consumed: data.len() - entry.len() + end_offset,
        warnings,
    })
}

/// Maximum encodable FlowSpec NLRI length: the wire length field is 12 bits
/// (RFC 8955 §4.1 — a 2-octet length has its high nibble fixed to 0xF).
pub(crate) const FLOWSPEC_NLRI_MAX_LEN: usize = 0x0FFF;

/// Encode Flow-Spec NLRI to byte data
///
/// Infers the address family from the components (IPv6 components select
/// IPv6) and the SAFI from the Route Distinguisher. Use
/// [`encode_flowspec_nlri_for_family`] when the family is known so family
/// mismatches are rejected instead of guessed.
pub fn encode_flowspec_nlri(nlri: &FlowSpecNlri) -> Result<Vec<u8>, EncodingError> {
    let afi = if nlri.is_ipv6() { Afi::Ipv6 } else { Afi::Ipv4 };
    let safi = if nlri.route_distinguisher.is_some() {
        Safi::FlowSpecL3Vpn
    } else {
        Safi::FlowSpec
    };
    encode_flowspec_nlri_for_family(nlri, afi, safi)
}

/// Encode one Flow-Spec NLRI for a known AFI and SAFI (RFC 8955 §4,
/// RFC 8956 §3).
///
/// SAFI 134 requires a Route Distinguisher and SAFI 133 forbids one; IPv4
/// components are rejected for AFI 2 and IPv6 components (including the
/// Flow Label) for AFI 1; operator value lengths must be 1, 2, 4 or 8.
pub fn encode_flowspec_nlri_for_family(
    nlri: &FlowSpecNlri,
    afi: Afi,
    safi: Safi,
) -> Result<Vec<u8>, EncodingError> {
    encode_flowspec_nlri_impl(nlri, afi, safi, nlri.path_id.is_some())
}

/// Encode one Flow-Spec NLRI with an explicit ADD-PATH state (RFC 7911).
///
/// With `add_path` the 4-octet Path Identifier is written ahead of the
/// Flow-Spec length field; the state must agree with `nlri.path_id`.
pub fn encode_flowspec_nlri_for_family_with_path(
    nlri: &FlowSpecNlri,
    afi: Afi,
    safi: Safi,
    add_path: bool,
) -> Result<Vec<u8>, EncodingError> {
    encode_flowspec_nlri_impl(nlri, afi, safi, add_path)
}

fn encode_flowspec_nlri_impl(
    nlri: &FlowSpecNlri,
    afi: Afi,
    safi: Safi,
    add_path: bool,
) -> Result<Vec<u8>, EncodingError> {
    match (add_path, nlri.path_id) {
        (true, None) => {
            return Err(EncodingError::unencodable(
                "FlowSpec NLRI path id",
                "ADD-PATH is requested but the rule carries no path identifier",
            ))
        }
        (false, Some(_)) => {
            return Err(EncodingError::unencodable(
                "FlowSpec NLRI path id",
                "the rule carries a path identifier but ADD-PATH is not enabled",
            ))
        }
        _ => {}
    }
    match (safi, &nlri.route_distinguisher) {
        (Safi::FlowSpec, None) | (Safi::FlowSpecL3Vpn, Some(_)) => {}
        (Safi::FlowSpec, Some(_)) => {
            return Err(EncodingError::unencodable(
                "FlowSpec NLRI Route Distinguisher",
                "a Route Distinguisher is only defined for SAFI 134",
            ))
        }
        (Safi::FlowSpecL3Vpn, None) => {
            return Err(EncodingError::unencodable(
                "FlowSpec NLRI Route Distinguisher",
                "SAFI 134 requires a Route Distinguisher",
            ))
        }
        _ => {
            return Err(EncodingError::unencodable(
                "FlowSpec NLRI",
                format!("{safi:?} is not a Flow-Spec subsequent address family"),
            ))
        }
    }
    if !matches!(afi, Afi::Ipv4 | Afi::Ipv6) {
        return Err(EncodingError::unencodable(
            "FlowSpec NLRI",
            format!("{afi:?} is not a Flow-Spec address family"),
        ));
    }
    if nlri.components.is_empty() {
        return Err(EncodingError::unencodable(
            "FlowSpec NLRI",
            "a Flow-Spec NLRI carries at least one component",
        ));
    }

    let mut data = Vec::new();
    if let Some(route_distinguisher) = &nlri.route_distinguisher {
        data.extend_from_slice(&route_distinguisher.0);
    }

    // Encode each component
    let mut previous_type: Option<u8> = None;
    for component in &nlri.components {
        let component_type = component.component_type();
        if let Some(previous) = previous_type {
            if component_type <= previous {
                return Err(EncodingError::unencodable(
                    "FlowSpec NLRI",
                    "components must be in strictly ascending type order without duplicates (RFC 8955 §4.2)",
                ));
            }
        }
        previous_type = Some(component_type);
        data.push(component_type);

        match component {
            FlowSpecComponent::DestinationPrefix(prefix)
            | FlowSpecComponent::SourcePrefix(prefix) => {
                if afi != Afi::Ipv4 || !matches!(prefix.prefix, ipnet::IpNet::V4(_)) {
                    return Err(EncodingError::unencodable(
                        "FlowSpec prefix component",
                        "IPv4 prefix components are only valid for AFI 1",
                    ));
                }
                encode_prefix(prefix, &mut data);
            }
            FlowSpecComponent::DestinationIpv6Prefix { offset, prefix }
            | FlowSpecComponent::SourceIpv6Prefix { offset, prefix } => {
                if afi != Afi::Ipv6 {
                    return Err(EncodingError::unencodable(
                        "FlowSpec IPv6 prefix component",
                        "IPv6 prefix components are only valid for AFI 2",
                    ));
                }
                encode_ipv6_prefix(*offset, prefix, &mut data)?;
            }
            FlowSpecComponent::FlowLabel(ops) => {
                if afi != Afi::Ipv6 {
                    return Err(EncodingError::unencodable(
                        "FlowSpec Flow Label component",
                        "the Flow Label component is only defined for AFI 2",
                    ));
                }
                encode_numeric_operators(ops, &mut data)?;
            }
            FlowSpecComponent::IpProtocol(ops)
            | FlowSpecComponent::Port(ops)
            | FlowSpecComponent::DestinationPort(ops)
            | FlowSpecComponent::SourcePort(ops)
            | FlowSpecComponent::IcmpType(ops)
            | FlowSpecComponent::IcmpCode(ops)
            | FlowSpecComponent::PacketLength(ops) => {
                encode_numeric_operators(ops, &mut data)?;
            }
            FlowSpecComponent::Dscp(ops) => {
                if ops.iter().any(|op| op.value_length != 1) {
                    return Err(EncodingError::unencodable(
                        "FlowSpec DSCP component",
                        "DSCP operators must use 1-octet values (RFC 8955 §4.2.2.11)",
                    ));
                }
                encode_numeric_operators(ops, &mut data)?;
            }
            FlowSpecComponent::TcpFlags(ops) => {
                if ops.iter().any(|op| !matches!(op.value_length, 1 | 2)) {
                    return Err(EncodingError::unencodable(
                        "FlowSpec TCP Flags component",
                        "TCP Flags operators must use 1- or 2-octet values (RFC 8955 §4.2.2.9)",
                    ));
                }
                encode_bitmask_operators(ops, &mut data)?;
            }
            FlowSpecComponent::Fragment(ops) => {
                if ops.iter().any(|op| op.value_length != 1) {
                    return Err(EncodingError::unencodable(
                        "FlowSpec Fragment component",
                        "Fragment operators must use 1-octet values (RFC 8955 §4.2.2.12)",
                    ));
                }
                encode_bitmask_operators(ops, &mut data)?;
            }
        }
    }

    // Prepend length; the wire length field is 12-bit, not a full u16. For
    // SAFI 134 the length includes the 8-octet Route Distinguisher above.
    check_max(
        "FlowSpec NLRI total length",
        data.len(),
        FLOWSPEC_NLRI_MAX_LEN,
    )?;
    let mut result = Vec::new();
    if let Some(path_id) = nlri.path_id.filter(|_| add_path) {
        result.extend_from_slice(&path_id.to_be_bytes());
    }
    encode_length(data.len() as u16, &mut result);
    result.extend(data);
    Ok(result)
}

/// Parse length field (1 or 2 octets)
pub(crate) fn parse_length(data: &[u8], offset: &mut usize) -> Result<u16, FlowSpecError> {
    if *offset >= data.len() {
        return Err(FlowSpecError::InsufficientData);
    }

    let first_byte = data[*offset];
    *offset += 1;

    if first_byte < 240 {
        Ok(first_byte as u16)
    } else {
        if *offset >= data.len() {
            return Err(FlowSpecError::InsufficientData);
        }
        let second_byte = data[*offset];
        *offset += 1;
        Ok(((first_byte & 0x0F) as u16) << 8 | second_byte as u16)
    }
}

/// Encode length field (1 or 2 octets)
pub(crate) fn encode_length(length: u16, data: &mut Vec<u8>) {
    if length < 240 {
        data.push(length as u8);
    } else {
        data.push(0xF0 | ((length >> 8) as u8));
        data.push(length as u8);
    }
}

/// Parse an IPv4 prefix component (Types 1 & 2, RFC 8955 §4.2.2.1-2)
fn parse_ipv4_prefix_component(
    data: &[u8],
    offset: &mut usize,
) -> Result<NetworkPrefix, FlowSpecError> {
    if *offset >= data.len() {
        return Err(FlowSpecError::InsufficientData);
    }

    let prefix_len = data[*offset];
    *offset += 1;

    if prefix_len > 32 {
        return Err(FlowSpecError::InvalidPrefix);
    }

    let prefix_bytes = prefix_len.div_ceil(8) as usize;
    if *offset + prefix_bytes > data.len() {
        return Err(FlowSpecError::InsufficientData);
    }

    let prefix_data = &data[*offset..*offset + prefix_bytes];
    *offset += prefix_bytes;

    let mut addr_bytes = [0u8; 4];
    addr_bytes[..prefix_data.len()].copy_from_slice(prefix_data);
    let addr = std::net::Ipv4Addr::from(addr_bytes);
    let ipnet =
        IpNet::V4(ipnet::Ipv4Net::new(addr, prefix_len).map_err(|_| FlowSpecError::InvalidPrefix)?);
    Ok(NetworkPrefix::new(ipnet, None))
}

/// Parse an IPv6 prefix component (Types 1 & 2, RFC 8956 §3.1):
/// `length (1), offset (1), pattern (ceil((length - offset) / 8))`.
///
/// `length == 0 && offset == 0` is the match-all prefix; otherwise the
/// component is malformed unless `offset < length < 129`. Padding bits after
/// the pattern are ignored on decoding.
fn parse_ipv6_prefix_component(
    data: &[u8],
    offset: &mut usize,
) -> Result<(u8, NetworkPrefix), FlowSpecError> {
    if *offset + 2 > data.len() {
        return Err(FlowSpecError::InsufficientData);
    }

    let prefix_len = data[*offset];
    let prefix_offset = data[*offset + 1];
    *offset += 2;

    if !(prefix_len == 0 && prefix_offset == 0)
        && !(prefix_offset < prefix_len && prefix_len <= 128)
    {
        return Err(FlowSpecError::InvalidPrefix);
    }

    let pattern_bits = (prefix_len - prefix_offset) as usize;
    let pattern_bytes = pattern_bits.div_ceil(8);
    if *offset + pattern_bytes > data.len() {
        return Err(FlowSpecError::InsufficientData);
    }

    let pattern = &data[*offset..*offset + pattern_bytes];
    *offset += pattern_bytes;

    let mut addr_bytes = [0u8; 16];
    for bit in 0..pattern_bits {
        let value = (pattern[bit / 8] >> (7 - (bit % 8))) & 1;
        if value != 0 {
            let dst_bit = usize::from(prefix_offset) + bit;
            addr_bytes[dst_bit / 8] |= 1 << (7 - (dst_bit % 8));
        }
    }
    let addr = Ipv6Addr::from(addr_bytes);
    let ipnet = ipnet::Ipv6Net::new(addr, prefix_len).map_err(|_| FlowSpecError::InvalidPrefix)?;
    Ok((prefix_offset, NetworkPrefix::new(IpNet::V6(ipnet), None)))
}

/// Parse destination prefix (Type 1)
fn parse_destination_prefix(
    data: &[u8],
    offset: &mut usize,
    afi: Afi,
) -> Result<FlowSpecComponent, FlowSpecError> {
    if afi == Afi::Ipv6 {
        let (prefix_offset, prefix) = parse_ipv6_prefix_component(data, offset)?;
        Ok(FlowSpecComponent::DestinationIpv6Prefix {
            offset: prefix_offset,
            prefix,
        })
    } else {
        let prefix = parse_ipv4_prefix_component(data, offset)?;
        Ok(FlowSpecComponent::DestinationPrefix(prefix))
    }
}

/// Parse source prefix (Type 2)
fn parse_source_prefix(
    data: &[u8],
    offset: &mut usize,
    afi: Afi,
) -> Result<FlowSpecComponent, FlowSpecError> {
    if afi == Afi::Ipv6 {
        let (prefix_offset, prefix) = parse_ipv6_prefix_component(data, offset)?;
        Ok(FlowSpecComponent::SourceIpv6Prefix {
            offset: prefix_offset,
            prefix,
        })
    } else {
        let prefix = parse_ipv4_prefix_component(data, offset)?;
        Ok(FlowSpecComponent::SourcePrefix(prefix))
    }
}

/// Parse numeric operators sequence
fn parse_numeric_operators(
    data: &[u8],
    offset: &mut usize,
) -> Result<Vec<NumericOperator>, FlowSpecError> {
    let mut operators = Vec::new();
    let mut first = true;

    loop {
        if *offset >= data.len() {
            return Err(FlowSpecError::InsufficientData);
        }

        let operator_byte = data[*offset];
        *offset += 1;

        let value_length = match (operator_byte >> 4) & 0x03 {
            0 => 1,
            1 => 2,
            2 => 4,
            3 => 8,
            _ => {
                return Err(FlowSpecError::InvalidValueLength(
                    (operator_byte >> 4) & 0x03,
                ))
            }
        };

        if *offset + value_length > data.len() {
            return Err(FlowSpecError::InsufficientData);
        }

        let value = read_value(&data[*offset..*offset + value_length]);
        *offset += value_length;

        let mut operator = NumericOperator::from_byte_and_value(operator_byte, value)?;
        // RFC 8955 §4.2.1.1: the AND bit in the first operator octet of a
        // sequence MUST be treated as unset on decoding.
        if first {
            operator.and_with_next = false;
            first = false;
        }
        let is_end = operator.end_of_list;
        operators.push(operator);

        if is_end {
            break;
        }
    }

    Ok(operators)
}

/// Parse bitmask operators sequence
fn parse_bitmask_operators(
    data: &[u8],
    offset: &mut usize,
) -> Result<Vec<BitmaskOperator>, FlowSpecError> {
    let mut operators = Vec::new();
    let mut first = true;

    loop {
        if *offset >= data.len() {
            return Err(FlowSpecError::InsufficientData);
        }

        let operator_byte = data[*offset];
        *offset += 1;

        let value_length = match (operator_byte >> 4) & 0x03 {
            0 => 1,
            1 => 2,
            2 => 4,
            3 => 8,
            _ => {
                return Err(FlowSpecError::InvalidValueLength(
                    (operator_byte >> 4) & 0x03,
                ))
            }
        };

        if *offset + value_length > data.len() {
            return Err(FlowSpecError::InsufficientData);
        }

        let bitmask = read_value(&data[*offset..*offset + value_length]);
        *offset += value_length;

        let mut operator = BitmaskOperator::from_byte_and_value(operator_byte, bitmask)?;
        // RFC 8955 §4.2.1.1 / §4.2.1.2: the AND bit in the first operator
        // octet of a sequence MUST be treated as unset on decoding.
        if first {
            operator.and_with_next = false;
            first = false;
        }
        let is_end = operator.end_of_list;
        operators.push(operator);

        if is_end {
            break;
        }
    }

    Ok(operators)
}

/// Read value from bytes (big-endian)
fn read_value(bytes: &[u8]) -> u64 {
    let mut value = 0u64;
    for &byte in bytes {
        value = (value << 8) | byte as u64;
    }
    value
}

/// Write value to bytes (big-endian)
fn write_value(value: u64, length: usize, data: &mut Vec<u8>) {
    for i in (0..length).rev() {
        data.push((value >> (i * 8)) as u8);
    }
}

// Component parsers
/// Whether `value_length` is one of the lengths the RFC recommends for this
/// component type (SHOULD-level findings only; MUST checks are enforced while
/// parsing the component).
fn is_recommended_value_length(component_type: u8, value_length: u8) -> bool {
    match component_type {
        3 | 7 | 8 => value_length == 1,
        4 | 5 | 6 | 10 => matches!(value_length, 1 | 2),
        13 => value_length == 4,
        _ => true,
    }
}

/// Record one FlowSpecNonRecommendedValueLength finding if any operator in
/// the component uses a value length the RFC only SHOULD avoid.
fn record_non_recommended_length(
    component_type: u8,
    afi: Afi,
    safi: Safi,
    operators: &[NumericOperator],
    warnings: &mut Vec<BgpValidationWarning>,
) {
    if let Some(operator) = operators
        .iter()
        .find(|op| !is_recommended_value_length(component_type, op.value_length))
    {
        warnings.push(BgpValidationWarning::FlowSpecNonRecommendedValueLength {
            afi,
            safi,
            nlri_type: "unknown",
            component_type,
            value_length: operator.value_length,
        });
    }
}

/// Type 9 TCP Flags: bitmask MUST be 1 or 2 octets (RFC 8955 §4.2.2.9).
fn parse_tcp_flags(data: &[u8], offset: &mut usize) -> Result<FlowSpecComponent, FlowSpecError> {
    let operators = parse_bitmask_operators(data, offset)?;
    if let Some(operator) = operators
        .iter()
        .find(|op| !matches!(op.value_length, 1 | 2))
    {
        return Err(FlowSpecError::InvalidValueLength(operator.value_length));
    }
    Ok(FlowSpecComponent::TcpFlags(operators))
}

/// Type 11 DSCP: value MUST be a single octet and only the six least
/// significant bits are the DSCP value (RFC 8955 §4.2.2.11).
fn parse_dscp(data: &[u8], offset: &mut usize) -> Result<FlowSpecComponent, FlowSpecError> {
    let mut operators = parse_numeric_operators(data, offset)?;
    for operator in &mut operators {
        if operator.value_length != 1 {
            return Err(FlowSpecError::InvalidValueLength(operator.value_length));
        }
        operator.value &= 0x3F;
    }
    Ok(FlowSpecComponent::Dscp(operators))
}

/// Type 12 Fragment: bitmask MUST be a single octet. Bits outside the
/// type-specific value set are reserved and ignored on decoding: DF/IsF/FF/LF
/// for IPv4 (mask 0x0F, RFC 8955 §4.2.2.12), IsF/FF/LF for IPv6 (mask 0x0E,
/// RFC 8956 §3.6).
fn parse_fragment(
    data: &[u8],
    offset: &mut usize,
    afi: Afi,
) -> Result<FlowSpecComponent, FlowSpecError> {
    let mut operators = parse_bitmask_operators(data, offset)?;
    let mask = if afi == Afi::Ipv6 { 0x0E } else { 0x0F };
    for operator in &mut operators {
        if operator.value_length != 1 {
            return Err(FlowSpecError::InvalidValueLength(operator.value_length));
        }
        operator.bitmask &= mask;
    }
    Ok(FlowSpecComponent::Fragment(operators))
}

// Encoding functions
fn encode_prefix(prefix: &NetworkPrefix, data: &mut Vec<u8>) {
    let prefix_len = prefix.prefix.prefix_len();
    data.push(prefix_len);

    let prefix_bytes = prefix_len.div_ceil(8);
    let addr_bytes = match prefix.prefix.addr() {
        std::net::IpAddr::V4(addr) => addr.octets().to_vec(),
        std::net::IpAddr::V6(addr) => addr.octets().to_vec(),
    };

    data.extend(&addr_bytes[..prefix_bytes as usize]);
}

fn encode_ipv6_prefix(
    offset: u8,
    prefix: &NetworkPrefix,
    data: &mut Vec<u8>,
) -> Result<(), EncodingError> {
    let IpNet::V6(net) = prefix.prefix else {
        return Err(EncodingError::unencodable(
            "FlowSpec IPv6 prefix",
            "expected an IPv6 prefix",
        ));
    };
    let length = net.prefix_len();
    if !((length == 0 && offset == 0) || (offset < length && length <= 128)) {
        return Err(EncodingError::unencodable(
            "FlowSpec IPv6 prefix",
            format!("length {length} and offset {offset} do not satisfy offset < length <= 128"),
        ));
    }
    data.push(length);
    data.push(offset);

    let pattern_bits = usize::from(length - offset);
    let pattern_bytes = pattern_bits.div_ceil(8);
    if pattern_bytes == 0 {
        return Ok(());
    }
    let addr = u128::from(net.addr());
    let mut pattern = vec![0u8; pattern_bytes];
    for bit in 0..pattern_bits {
        let src_bit = usize::from(offset) + bit;
        if (addr >> (127 - src_bit)) & 1 != 0 {
            pattern[bit / 8] |= 1 << (7 - (bit % 8));
        }
    }
    data.extend(pattern);
    Ok(())
}

fn encode_operator_value(
    value: u64,
    value_length: u8,
    data: &mut Vec<u8>,
) -> Result<(), EncodingError> {
    if !matches!(value_length, 1 | 2 | 4 | 8) {
        return Err(EncodingError::unencodable(
            "FlowSpec operator value length",
            format!("{value_length} is not 1, 2, 4 or 8 octets"),
        ));
    }
    if value_length < 8 && value >= (1u64 << (8 * value_length)) {
        return Err(EncodingError::unencodable(
            "FlowSpec operator value",
            format!("value {value} does not fit {value_length} octets"),
        ));
    }
    write_value(value, usize::from(value_length), data);
    Ok(())
}

fn encode_numeric_operators(
    operators: &[NumericOperator],
    data: &mut Vec<u8>,
) -> Result<(), EncodingError> {
    if operators.is_empty() {
        return Err(EncodingError::unencodable(
            "FlowSpec operator list",
            "a component must carry at least one operator",
        ));
    }
    if operators[0].and_with_next {
        return Err(EncodingError::unencodable(
            "FlowSpec numeric operator",
            "the first operator must not set the AND flag (RFC 8955 §4.2.1.1)",
        ));
    }
    for (index, operator) in operators.iter().enumerate() {
        let last = index + 1 == operators.len();
        if operator.end_of_list != last {
            return Err(EncodingError::unencodable(
                "FlowSpec numeric operator",
                "only the final operator may set the end-of-list flag",
            ));
        }
        let byte = operator.to_byte();
        let mut value = Vec::with_capacity(8);
        encode_operator_value(operator.value, operator.value_length, &mut value)?;
        data.push(byte);
        data.extend_from_slice(&value);
    }
    Ok(())
}

fn encode_bitmask_operators(
    operators: &[BitmaskOperator],
    data: &mut Vec<u8>,
) -> Result<(), EncodingError> {
    if operators.is_empty() {
        return Err(EncodingError::unencodable(
            "FlowSpec operator list",
            "a component must carry at least one operator",
        ));
    }
    if operators[0].and_with_next {
        return Err(EncodingError::unencodable(
            "FlowSpec bitmask operator",
            "the first operator must not set the AND flag (RFC 8955 §4.2.1.2)",
        ));
    }
    for (index, operator) in operators.iter().enumerate() {
        let last = index + 1 == operators.len();
        if operator.end_of_list != last {
            return Err(EncodingError::unencodable(
                "FlowSpec bitmask operator",
                "only the final operator may set the end-of-list flag",
            ));
        }
        let byte = operator.to_byte();
        let mut value = Vec::with_capacity(8);
        encode_operator_value(operator.bitmask, operator.value_length, &mut value)?;
        data.push(byte);
        data.extend_from_slice(&value);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: an oversized prefix length (>128) must be rejected before
    /// the address bytes are copied, rather than panicking on an out-of-bounds
    /// copy into the fixed 16-byte buffer.
    #[test]
    fn test_parse_prefix_component_oversized_len_no_panic() {
        // prefix_len = 0xFF (255) → rejected before any bytes are read.
        let mut data = vec![0xFF];
        data.extend(std::iter::repeat_n(0u8, 32));
        let mut offset = 0;
        assert!(matches!(
            parse_ipv4_prefix_component(&data, &mut offset),
            Err(FlowSpecError::InvalidPrefix)
        ));
    }

    #[test]
    fn test_length_encoding() {
        // Test short length
        let mut data = Vec::new();
        encode_length(100, &mut data);
        assert_eq!(data, vec![100]);

        let mut offset = 0;
        let parsed_len = parse_length(&data, &mut offset).unwrap();
        assert_eq!(parsed_len, 100);
        assert_eq!(offset, 1);

        // Test extended length
        let mut data = Vec::new();
        encode_length(1000, &mut data);
        assert_eq!(data, vec![0xF3, 0xE8]); // 1000 = 0x3E8

        let mut offset = 0;
        let parsed_len = parse_length(&data, &mut offset).unwrap();
        assert_eq!(parsed_len, 1000);
        assert_eq!(offset, 2);
    }

    #[test]
    fn test_read_write_value() {
        // Test 1 byte
        assert_eq!(read_value(&[0x25]), 0x25);

        // Test 2 bytes
        assert_eq!(read_value(&[0x01, 0xBB]), 443);

        // Test 4 bytes
        assert_eq!(read_value(&[0x00, 0x00, 0x00, 0x50]), 80);

        // Test writing
        let mut data = Vec::new();
        write_value(443, 2, &mut data);
        assert_eq!(data, vec![0x01, 0xBB]);
    }

    #[test]
    fn test_simple_nlri_parsing() {
        // Packets to 192.0.2.0/24 and TCP (protocol 6)
        let data = vec![
            0x08, // Length: 8 bytes (the actual NLRI content length)
            0x01, // Type 1: Destination Prefix
            0x18, // /24
            0xC0, 0x00, 0x02, // 192.0.2.0
            0x03, // Type 3: IP Protocol
            0x81, // end=1, and=0, len=00, eq=1
            0x06, // TCP
        ];

        let nlri = parse_flowspec_nlri(&data).unwrap();
        assert_eq!(nlri.components.len(), 2);

        match &nlri.components[0] {
            FlowSpecComponent::DestinationPrefix(prefix) => {
                assert_eq!(prefix.to_string(), "192.0.2.0/24");
            }
            _ => panic!("Expected destination prefix"),
        }

        match &nlri.components[1] {
            FlowSpecComponent::IpProtocol(ops) => {
                assert_eq!(ops.len(), 1);
                assert_eq!(ops[0].value, 6);
                assert!(ops[0].equal);
            }
            _ => panic!("Expected IP protocol"),
        }
    }

    #[test]
    fn test_nlri_round_trip() {
        let original_nlri = FlowSpecNlri::new(vec![
            FlowSpecComponent::DestinationPrefix(NetworkPrefix::from_str("192.0.2.0/24").unwrap()),
            FlowSpecComponent::IpProtocol(vec![NumericOperator::equal_to(6)]),
            FlowSpecComponent::DestinationPort(vec![NumericOperator::equal_to(80)]),
        ]);

        let encoded = encode_flowspec_nlri(&original_nlri).unwrap();
        let parsed_nlri = parse_flowspec_nlri(&encoded).unwrap();

        assert_eq!(original_nlri, parsed_nlri);
    }
}
