//! BGP Link-State attribute and RFC 9552 base NLRI parsing

use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::encoder::sink::{put_u16_len_slice, with_u16_len};
use crate::error::{EncodingError, ParserError};
use crate::models::*;
use crate::parser::ReadUtils;

/// Parse BGP Link-State attribute (type 29)
pub fn parse_link_state_attribute(mut data: Bytes) -> Result<AttributeValue, ParserError> {
    let mut attr = LinkStateAttribute::new();

    while data.remaining() >= 4 {
        let tlv_type = data.read_u16()?;
        let tlv_length = data.read_u16()?;

        if data.remaining() < tlv_length as usize {
            return Err(ParserError::TruncatedMsg(format!(
                "Expected {} bytes for TLV, but only {} remaining",
                tlv_length,
                data.remaining()
            )));
        }

        let tlv_data = data.read_n_bytes(tlv_length as usize)?;

        // Parse based on TLV type
        match tlv_type {
            // Node Attribute TLVs (1024-1039)
            1024..=1039 => {
                let node_attr_type = NodeAttributeType::from(tlv_type);
                if node_attr_type == NodeAttributeType::Reserved {
                    attr.add_unknown_attribute(Tlv::new(tlv_type, tlv_data.to_vec()));
                } else {
                    attr.add_node_attribute(node_attr_type, tlv_data.to_vec());
                }
            }
            // Link Attribute TLVs (1088-1103)
            1088..=1103 => {
                let link_attr_type = LinkAttributeType::from(tlv_type);
                if link_attr_type == LinkAttributeType::Reserved {
                    attr.add_unknown_attribute(Tlv::new(tlv_type, tlv_data.to_vec()));
                } else {
                    attr.add_link_attribute(link_attr_type, tlv_data.to_vec());
                }
            }
            // Link Attribute TLVs (1114-1120, 1122) - RFC 8571, RFC 9294
            1114..=1120 | 1122 => {
                let link_attr_type = LinkAttributeType::from(tlv_type);
                if link_attr_type == LinkAttributeType::Reserved {
                    attr.add_unknown_attribute(Tlv::new(tlv_type, tlv_data.to_vec()));
                } else {
                    attr.add_link_attribute(link_attr_type, tlv_data.to_vec());
                }
            }
            // Link Attribute TLVs (1172) - RFC 9085
            1172 => {
                let link_attr_type = LinkAttributeType::from(tlv_type);
                if link_attr_type == LinkAttributeType::Reserved {
                    attr.add_unknown_attribute(Tlv::new(tlv_type, tlv_data.to_vec()));
                } else {
                    attr.add_link_attribute(link_attr_type, tlv_data.to_vec());
                }
            }
            // Prefix Attribute TLVs (1152-1163, 1170-1171, 1174)
            1152..=1163 | 1170..=1171 | 1174 => {
                let prefix_attr_type = PrefixAttributeType::from(tlv_type);
                if prefix_attr_type == PrefixAttributeType::Reserved {
                    attr.add_unknown_attribute(Tlv::new(tlv_type, tlv_data.to_vec()));
                } else {
                    attr.add_prefix_attribute(prefix_attr_type, tlv_data.to_vec());
                }
            }
            // Unknown/Reserved TLVs
            _ => {
                attr.add_unknown_attribute(Tlv::new(tlv_type, tlv_data.to_vec()));
            }
        }
    }

    Ok(AttributeValue::LinkState(attr))
}

/// Parse BGP Link-State NLRI (RFC 9552 base types 1-4, SAFI 71).
///
/// `additional_paths` is rejected rather than guessed: `LinkStateNlri` has no
/// path-id field, so accepting ADD-PATH here would either misread the path id
/// as an NLRI type/length or silently drop it. The enclosing MP attribute is
/// retained raw by the caller instead.
pub fn parse_link_state_nlri(
    mut data: Bytes,
    _afi: Afi,
    safi: Safi,
    next_hop: Option<NextHopAddress>,
    is_reachable: bool,
    additional_paths: bool,
) -> Result<Nlri, ParserError> {
    if safi != Safi::LinkState {
        return Err(ParserError::Unsupported(format!(
            "BGP-LS NLRI with SAFI {:?} is not modeled (SAFI 72 requires a route distinguisher)",
            safi
        )));
    }
    if additional_paths {
        return Err(ParserError::Unsupported(
            "BGP-LS NLRI with ADD-PATH is not modeled".to_string(),
        ));
    }
    if is_reachable {
        match &next_hop {
            None => {
                return Err(ParserError::ParseError(
                    "BGP-LS MP_REACH_NLRI has no next hop".to_string(),
                ))
            }
            Some(NextHopAddress::VpnIpv4(_, _))
            | Some(NextHopAddress::VpnIpv6(_, _))
            | Some(NextHopAddress::VpnIpv6LinkLocal(_, _, _, _)) => {
                return Err(ParserError::Unsupported(
                    "BGP-LS SAFI 71 does not use a VPN next hop".to_string(),
                ))
            }
            Some(NextHopAddress::Ipv4(_))
            | Some(NextHopAddress::Ipv6(_))
            | Some(NextHopAddress::Ipv6LinkLocal(_, _)) => {}
        }
    } else if next_hop.is_some() {
        return Err(ParserError::ParseError(
            "BGP-LS MP_UNREACH_NLRI must not carry a next hop".to_string(),
        ));
    }

    let mut nlri_list = Vec::new();
    while data.remaining() > 0 {
        if data.remaining() < 4 {
            return Err(ParserError::TruncatedMsg(format!(
                "BGP-LS NLRI has {} trailing byte(s) without a type/length header",
                data.remaining()
            )));
        }
        let nlri_type = data.read_u16()?;
        let nlri_len = data.read_u16()?;
        if data.remaining() < nlri_len as usize {
            return Err(ParserError::TruncatedMsg(format!(
                "Expected {} bytes for BGP-LS NLRI, but only {} remaining",
                nlri_len,
                data.remaining()
            )));
        }
        let nlri_data = data.split_to(nlri_len as usize);
        nlri_list.push(parse_single_link_state_nlri(nlri_type, nlri_data)?);
    }

    let nlri = if is_reachable {
        // Keep the complete next hop. `NextHopAddress::Ipv6LinkLocal` retains
        // both halves of an RFC 2545 pair in wire order; `global_addr()` and
        // `link_local_addr()` resolve them by scope for consumers.
        Nlri::new_link_state_reachable_with_next_hop(next_hop, safi, nlri_list)
    } else {
        Nlri::new_link_state_unreachable(safi, nlri_list)
    };

    Ok(nlri)
}

/// Whether `protocol_id` is in RFC 9552 §5.2 Table 2 (Protocol-IDs 1-6).
///
/// RFC 9552 §5.2 scopes the base Node, Link, and Prefix Descriptor rules to
/// Table 2; extension protocols such as BGP-EPE (RFC 9086), RSVP-TE, and SR
/// Policy (RFC 9857) define their own NLRI/descriptor rules.
fn is_rfc9552_base_protocol(protocol_id: ProtocolId) -> bool {
    matches!(
        protocol_id,
        ProtocolId::IsisL1
            | ProtocolId::IsisL2
            | ProtocolId::Ospfv2
            | ProtocolId::Direct
            | ProtocolId::Static
            | ProtocolId::Ospfv3
    )
}

/// Parse a single Link-State NLRI entry.
///
/// Only the RFC 9552 base types and Table 2 Protocol-IDs (1-6) are decoded.
/// Types 5-7, extension Protocol-IDs 7-9, and unknown/private values have no
/// lossless typed model here, so they return `Unsupported` and the enclosing
/// MP attribute is raw-retained.
fn parse_single_link_state_nlri(
    nlri_type_raw: u16,
    mut data: Bytes,
) -> Result<LinkStateNlri, ParserError> {
    let nlri_type = match nlri_type_raw {
        1 => NlriType::Node,
        2 => NlriType::Link,
        3 => NlriType::Ipv4TopologyPrefix,
        4 => NlriType::Ipv6TopologyPrefix,
        other => {
            return Err(ParserError::Unsupported(format!(
                "BGP-LS NLRI type {other} is not modeled"
            )))
        }
    };

    // Parse Protocol-ID (1 byte) and Identifier (8 bytes)
    if data.remaining() < 9 {
        return Err(ParserError::TruncatedMsg(format!(
            "Expected at least 9 bytes for Link-State NLRI header, but only {} remaining",
            data.remaining()
        )));
    }

    let protocol_raw = data.read_u8()?;
    let protocol_id = ProtocolId::from(protocol_raw);
    if !is_rfc9552_base_protocol(protocol_id) {
        return Err(ParserError::Unsupported(format!(
            "BGP-LS Protocol-ID {protocol_raw} is not modeled"
        )));
    }
    let identifier = data.read_u64()?;

    // Parse descriptor containers/sequences based on NLRI type. The outer
    // NLRI length already bounds `data`; each nested length is checked again.
    let (local_node_descriptors, remote_node_descriptors, link_descriptors, prefix_descriptors) =
        match nlri_type {
            NlriType::Node => {
                let local_desc =
                    parse_node_descriptor_container(&mut data, 256, "Local Node Descriptors")?;
                if !data.is_empty() {
                    // RFC 9552 says unexpected TLVs must not make an NLRI
                    // malformed, but the typed model has no top-level slot for
                    // them. Preserve the bytes through the raw MP fallback
                    // rather than dropping or relocating them.
                    return Err(ParserError::Unsupported(
                        "BGP-LS Node NLRI has TLVs after its Local Node Descriptors".to_string(),
                    ));
                }
                (local_desc, None, None, None)
            }
            NlriType::Link => {
                let local_desc =
                    parse_node_descriptor_container(&mut data, 256, "Local Node Descriptors")?;
                let remote_desc =
                    parse_node_descriptor_container(&mut data, 257, "Remote Node Descriptors")?;
                let link_desc = parse_link_descriptor_sequence(&mut data, protocol_id)?;
                (local_desc, Some(remote_desc), Some(link_desc), None)
            }
            NlriType::Ipv4TopologyPrefix | NlriType::Ipv6TopologyPrefix => {
                let local_desc =
                    parse_node_descriptor_container(&mut data, 256, "Local Node Descriptors")?;
                let is_ipv6 = nlri_type == NlriType::Ipv6TopologyPrefix;
                let prefix_desc =
                    parse_prefix_descriptor_sequence(&mut data, is_ipv6, protocol_id)?;
                if prefix_desc.ip_reachability_information.is_none() {
                    return Err(ParserError::ParseError(
                        "BGP-LS Prefix NLRI is missing the mandatory IP Reachability Information TLV"
                            .to_string(),
                    ));
                }
                (local_desc, None, None, Some(prefix_desc))
            }
            // The match above admits exactly the four base types.
            _ => unreachable!("base BGP-LS NLRI type match"),
        };

    Ok(LinkStateNlri {
        nlri_type,
        protocol_id,
        identifier,
        local_node_descriptors,
        remote_node_descriptors,
        link_descriptors,
        prefix_descriptors,
    })
}

/// Parse a Local/Remote Node Descriptors TLV container.
///
/// RFC 9552 §5.2.1.2/§5.2.1.3: Type 256 (local) or 257 (remote), Length, then
/// Node Descriptor sub-TLVs. The previous implementation read the type as a
/// length, so conforming NLRIs never reached the sub-TLV parser.
fn parse_node_descriptor_container(
    data: &mut Bytes,
    expected_type: u16,
    label: &str,
) -> Result<NodeDescriptor, ParserError> {
    if data.remaining() < 4 {
        return Err(ParserError::TruncatedMsg(format!(
            "Expected a {label} TLV header, but only {} bytes remain",
            data.remaining()
        )));
    }
    let tlv_type = data.read_u16()?;
    let tlv_length = data.read_u16()?;
    if tlv_type != expected_type {
        return Err(ParserError::ParseError(format!(
            "Expected {label} TLV type {expected_type}, got {tlv_type}"
        )));
    }
    if tlv_length == 0 {
        return Err(ParserError::ParseError(format!("{label} TLV is empty")));
    }
    if data.remaining() < tlv_length as usize {
        return Err(ParserError::TruncatedMsg(format!(
            "Expected {tlv_length} bytes for {label}, but only {} remain",
            data.remaining()
        )));
    }
    let value = data.split_to(tlv_length as usize);
    parse_node_descriptor_value(value)
}

/// Parse the Node Descriptor sub-TLV payload inside a Local/Remote container.
fn parse_node_descriptor_value(mut data: Bytes) -> Result<NodeDescriptor, ParserError> {
    let mut node_desc = NodeDescriptor::default();
    let mut seen_types: Vec<u16> = Vec::new();

    while data.remaining() > 0 {
        if data.remaining() < 4 {
            return Err(ParserError::TruncatedMsg(format!(
                "Node Descriptor has {} trailing byte(s) without a sub-TLV header",
                data.remaining()
            )));
        }
        let sub_tlv_type = data.read_u16()?;
        let sub_tlv_len = data.read_u16()?;
        if data.remaining() < sub_tlv_len as usize {
            return Err(ParserError::TruncatedMsg(format!(
                "Expected {} bytes for Node Descriptor sub-TLV {sub_tlv_type}, but only {} remain",
                sub_tlv_len,
                data.remaining()
            )));
        }
        let sub_tlv_data = data.split_to(sub_tlv_len as usize);

        // RFC 9552 §5.2.1.4: at most one instance of each sub-TLV type may be
        // present, including types this implementation does not model.
        if seen_types.contains(&sub_tlv_type) {
            return Err(ParserError::ParseError(format!(
                "duplicate Node Descriptor sub-TLV type {sub_tlv_type}"
            )));
        }
        seen_types.push(sub_tlv_type);

        match NodeDescriptorType::from(sub_tlv_type) {
            NodeDescriptorType::AutonomousSystem => {
                if sub_tlv_len != 4 {
                    return Err(ParserError::ParseError(format!(
                        "Autonomous System sub-TLV length {sub_tlv_len} is not 4"
                    )));
                }
                let bytes = sub_tlv_data.as_ref();
                node_desc.autonomous_system =
                    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
            }
            NodeDescriptorType::BgpLsIdentifier => {
                if sub_tlv_len != 4 {
                    return Err(ParserError::ParseError(format!(
                        "BGP-LS Identifier sub-TLV length {sub_tlv_len} is not 4"
                    )));
                }
                let bytes = sub_tlv_data.as_ref();
                node_desc.bgp_ls_identifier =
                    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
            }
            NodeDescriptorType::OspfAreaId => {
                if sub_tlv_len != 4 {
                    return Err(ParserError::ParseError(format!(
                        "OSPF Area-ID sub-TLV length {sub_tlv_len} is not 4"
                    )));
                }
                let bytes = sub_tlv_data.as_ref();
                node_desc.ospf_area_id =
                    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
            }
            NodeDescriptorType::IgpRouterId => {
                node_desc.igp_router_id = Some(sub_tlv_data.to_vec());
            }
            _ => {
                node_desc
                    .unknown_tlvs
                    .push(Tlv::new(sub_tlv_type, sub_tlv_data.to_vec()));
            }
        }
    }

    Ok(node_desc)
}

/// Reject a repeated known sub-TLV instead of silently overwriting it.
fn mark_unique_known(
    seen: &mut Vec<u16>,
    sub_tlv_type: u16,
    label: &str,
) -> Result<(), ParserError> {
    if seen.contains(&sub_tlv_type) {
        return Err(ParserError::ParseError(format!(
            "duplicate {label} sub-TLV type {sub_tlv_type}"
        )));
    }
    seen.push(sub_tlv_type);
    Ok(())
}

/// Store the first valid instance of a repeatable address descriptor in the
/// singular typed field; retain later instances raw under the same TLV type.
fn store_repeated_address<T>(
    slot: &mut Option<T>,
    value: T,
    extra_tlvs: &mut Vec<Tlv>,
    type_code: u16,
    raw_value: &[u8],
) {
    if slot.is_none() {
        *slot = Some(value);
    } else {
        extra_tlvs.push(Tlv::new(type_code, raw_value.to_vec()));
    }
}

fn is_link_local_descriptor_addr(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(addr) => addr.is_link_local(),
        IpAddr::V6(addr) => addr.is_unicast_link_local(),
    }
}

/// Reject IPv4/IPv6 link-local Link Descriptor addresses (RFC 9552 §5.2.2).
///
/// This is a Table 2 rule; an extension protocol must be rejected at the NLRI
/// Protocol-ID gate until its descriptor rules are implemented.
fn reject_link_local_descriptor_addr(label: &str, address: IpAddr) -> Result<(), ParserError> {
    if is_link_local_descriptor_addr(address) {
        return Err(ParserError::ParseError(format!(
            "{label} {address} is link-local; RFC 9552 §5.2.2 forbids it"
        )));
    }
    Ok(())
}

fn parse_ipv4_link_descriptor_address(label: &str, raw: &[u8]) -> Result<Ipv4Addr, ParserError> {
    if raw.len() != 4 {
        return Err(ParserError::ParseError(format!(
            "{label} length {} is not 4",
            raw.len()
        )));
    }
    let address = Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]);
    reject_link_local_descriptor_addr(label, IpAddr::V4(address))?;
    Ok(address)
}

fn parse_ipv6_link_descriptor_address(label: &str, raw: &[u8]) -> Result<Ipv6Addr, ParserError> {
    if raw.len() != 16 {
        return Err(ParserError::ParseError(format!(
            "{label} length {} is not 16",
            raw.len()
        )));
    }
    let mut addr_bytes = [0u8; 16];
    addr_bytes.copy_from_slice(raw);
    let address = Ipv6Addr::from(addr_bytes);
    reject_link_local_descriptor_addr(label, IpAddr::V6(address))?;
    Ok(address)
}

/// Parse the Link Descriptor TLV sequence (RFC 9552 §5.2.2).
///
/// There is no enclosing length field: the sequence runs to the end of the
/// bounded NLRI body. Unknown TLVs are preserved in `unknown_tlvs`.
///
/// Interface and neighbor address TLVs (259-262) are repeatable: RFC 5305
/// §3.2/§3.3 and RFC 6119 §4.2/§4.3 say each can occur multiple times. The
/// first valid instance in wire order populates the singular typed field;
/// later valid instances are retained in `unknown_tlvs` under their original
/// type code so no address is lost.
///
/// A Multi-Topology ID TLV must carry exactly one 2-octet ID in a Link
/// Descriptor (RFC 9552 §5.2.2.1); multi-ID TLVs are nonconforming and cause
/// the enclosing MP attribute to be raw-retained by the caller.
fn parse_link_descriptor_sequence(
    data: &mut Bytes,
    protocol_id: ProtocolId,
) -> Result<LinkDescriptor, ParserError> {
    let mut link_desc = LinkDescriptor::default();
    let mut seen_known: Vec<u16> = Vec::new();

    while data.remaining() > 0 {
        if data.remaining() < 4 {
            return Err(ParserError::TruncatedMsg(format!(
                "Link Descriptor has {} trailing byte(s) without a TLV header",
                data.remaining()
            )));
        }
        let sub_tlv_type = data.read_u16()?;
        let sub_tlv_len = data.read_u16()?;
        if data.remaining() < sub_tlv_len as usize {
            return Err(ParserError::TruncatedMsg(format!(
                "Expected {} bytes for Link Descriptor TLV {sub_tlv_type}, but only {} remain",
                sub_tlv_len,
                data.remaining()
            )));
        }
        let sub_tlv_data = data.split_to(sub_tlv_len as usize);

        match LinkDescriptorType::from(sub_tlv_type) {
            LinkDescriptorType::LinkLocalRemoteIdentifiers => {
                mark_unique_known(&mut seen_known, sub_tlv_type, "Link Descriptor")?;
                if sub_tlv_len != 8 {
                    return Err(ParserError::ParseError(format!(
                        "Link Local/Remote Identifiers length {sub_tlv_len} is not 8"
                    )));
                }
                let bytes = sub_tlv_data.as_ref();
                let local_id = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                let remote_id = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
                link_desc.link_local_remote_identifiers = Some((local_id, remote_id));
            }
            LinkDescriptorType::Ipv4InterfaceAddress => store_repeated_address(
                &mut link_desc.ipv4_interface_address,
                parse_ipv4_link_descriptor_address("IPv4 Interface Address", &sub_tlv_data)?,
                &mut link_desc.unknown_tlvs,
                sub_tlv_type,
                &sub_tlv_data,
            ),
            LinkDescriptorType::Ipv4NeighborAddress => store_repeated_address(
                &mut link_desc.ipv4_neighbor_address,
                parse_ipv4_link_descriptor_address("IPv4 Neighbor Address", &sub_tlv_data)?,
                &mut link_desc.unknown_tlvs,
                sub_tlv_type,
                &sub_tlv_data,
            ),
            LinkDescriptorType::Ipv6InterfaceAddress => store_repeated_address(
                &mut link_desc.ipv6_interface_address,
                parse_ipv6_link_descriptor_address("IPv6 Interface Address", &sub_tlv_data)?,
                &mut link_desc.unknown_tlvs,
                sub_tlv_type,
                &sub_tlv_data,
            ),
            LinkDescriptorType::Ipv6NeighborAddress => store_repeated_address(
                &mut link_desc.ipv6_neighbor_address,
                parse_ipv6_link_descriptor_address("IPv6 Neighbor Address", &sub_tlv_data)?,
                &mut link_desc.unknown_tlvs,
                sub_tlv_type,
                &sub_tlv_data,
            ),
            LinkDescriptorType::MultiTopologyId => {
                mark_unique_known(&mut seen_known, sub_tlv_type, "Link Descriptor")?;
                if sub_tlv_len != 2 {
                    return Err(ParserError::ParseError(format!(
                        "Multi-Topology ID length {sub_tlv_len} is not 2 in a Link Descriptor"
                    )));
                }
                let bytes = sub_tlv_data.as_ref();
                link_desc.multi_topology_id =
                    Some(decode_descriptor_mt_id(bytes, protocol_id, "Link")?);
            }
            _ => {
                link_desc
                    .unknown_tlvs
                    .push(Tlv::new(sub_tlv_type, sub_tlv_data.to_vec()));
            }
        }
    }

    // RFC 9552 §5.2.2 (Table 2 protocols): if interface/neighbor addresses are
    // present, the Link Local/Remote Identifiers TLV MUST NOT be included. An
    // extension protocol must be rejected at the NLRI Protocol-ID gate until
    // its descriptor rules are implemented. A received NLRI that violates this
    // cannot be re-encoded from the typed representation, so it is raw-retained
    // instead of producing an unencodable typed object.
    if link_desc.link_local_remote_identifiers.is_some()
        && link_descriptor_has_addresses(&link_desc)
    {
        return Err(ParserError::ParseError(
            "Link Descriptor combines Link Local/Remote Identifiers with interface/neighbor addresses; RFC 9552 §5.2.2 forbids it"
                .to_string(),
        ));
    }

    Ok(link_desc)
}

/// Whether a Link Descriptor carries any interface/neighbor address, including
/// additional instances retained in `unknown_tlvs`.
fn link_descriptor_has_addresses(descriptor: &LinkDescriptor) -> bool {
    descriptor.ipv4_interface_address.is_some()
        || descriptor.ipv4_neighbor_address.is_some()
        || descriptor.ipv6_interface_address.is_some()
        || descriptor.ipv6_neighbor_address.is_some()
        || descriptor.unknown_tlvs.iter().any(|tlv| {
            (u16::from(LinkDescriptorType::Ipv4InterfaceAddress)
                ..=u16::from(LinkDescriptorType::Ipv6NeighborAddress))
                .contains(&tlv.tlv_type)
        })
}

/// Parse the Prefix Descriptor TLV sequence (RFC 9552 §5.2.3).
///
/// `is_ipv6` comes from the NLRI type (3 = IPv4, 4 = IPv6), not from the
/// prefix length: an IPv6 /32 and an IPv4 /32 are indistinguishable otherwise.
fn parse_prefix_descriptor_sequence(
    data: &mut Bytes,
    is_ipv6: bool,
    protocol_id: ProtocolId,
) -> Result<PrefixDescriptor, ParserError> {
    let mut prefix_desc = PrefixDescriptor::default();
    let mut seen_known: Vec<u16> = Vec::new();

    while data.remaining() > 0 {
        if data.remaining() < 4 {
            return Err(ParserError::TruncatedMsg(format!(
                "Prefix Descriptor has {} trailing byte(s) without a TLV header",
                data.remaining()
            )));
        }
        let sub_tlv_type = data.read_u16()?;
        let sub_tlv_len = data.read_u16()?;
        if data.remaining() < sub_tlv_len as usize {
            return Err(ParserError::TruncatedMsg(format!(
                "Expected {} bytes for Prefix Descriptor TLV {sub_tlv_type}, but only {} remain",
                sub_tlv_len,
                data.remaining()
            )));
        }
        let sub_tlv_data = data.split_to(sub_tlv_len as usize);

        match PrefixDescriptorType::from(sub_tlv_type) {
            PrefixDescriptorType::MultiTopologyId => {
                mark_unique_known(&mut seen_known, sub_tlv_type, "Prefix Descriptor")?;
                if sub_tlv_len != 2 {
                    return Err(ParserError::ParseError(format!(
                        "Multi-Topology ID length {sub_tlv_len} is not 2 in a Prefix Descriptor"
                    )));
                }
                let bytes = sub_tlv_data.as_ref();
                prefix_desc.multi_topology_id =
                    Some(decode_descriptor_mt_id(bytes, protocol_id, "Prefix")?);
            }
            PrefixDescriptorType::OspfRouteType => {
                mark_unique_known(&mut seen_known, sub_tlv_type, "Prefix Descriptor")?;
                if sub_tlv_len != 1 {
                    return Err(ParserError::ParseError(format!(
                        "OSPF Route Type length {sub_tlv_len} is not 1"
                    )));
                }
                if !is_valid_ospf_route_type(sub_tlv_data[0]) {
                    return Err(ParserError::ParseError(format!(
                        "OSPF Route Type {} is not one of the RFC 9552 values 1-6",
                        sub_tlv_data[0]
                    )));
                }
                prefix_desc.ospf_route_type = Some(sub_tlv_data[0]);
            }
            PrefixDescriptorType::IpReachabilityInformation => {
                mark_unique_known(&mut seen_known, sub_tlv_type, "Prefix Descriptor")?;
                prefix_desc.ip_reachability_information =
                    Some(parse_ip_prefix_from_bytes(&sub_tlv_data, is_ipv6)?);
            }
            _ => {
                prefix_desc
                    .unknown_tlvs
                    .push(Tlv::new(sub_tlv_type, sub_tlv_data.to_vec()));
            }
        }
    }

    Ok(prefix_desc)
}

/// Decode the single MT-ID of a Link/Prefix Descriptor TLV.
///
/// RFC 9552 §5.2.2.1: the upper four bits are reserved. For IS-IS they are
/// ignored on receipt; for OSPF they must be zero and only values 0-127 are
/// valid. Other Table 2 protocols have no RFC 9552 R-bit rule, so a non-zero
/// reserved field is reported as `Unsupported` rather than `ParseError`.
fn decode_descriptor_mt_id(
    bytes: &[u8],
    protocol_id: ProtocolId,
    descriptor: &str,
) -> Result<u16, ParserError> {
    let raw = u16::from_be_bytes([bytes[0], bytes[1]]);
    if raw & 0xF000 != 0 {
        return match protocol_id {
            ProtocolId::IsisL1 | ProtocolId::IsisL2 => Ok(raw & 0x0FFF),
            ProtocolId::Ospfv2 | ProtocolId::Ospfv3 => Err(ParserError::ParseError(format!(
                "{descriptor} Descriptor Multi-Topology ID {raw:#06x} has non-zero reserved bits"
            ))),
            _ => Err(ParserError::Unsupported(format!(
                "{descriptor} Descriptor Multi-Topology ID {raw:#06x} has non-zero reserved bits"
            ))),
        };
    }
    if matches!(protocol_id, ProtocolId::Ospfv2 | ProtocolId::Ospfv3) && raw > 127 {
        return Err(ParserError::ParseError(format!(
            "{descriptor} Descriptor OSPF Multi-Topology ID {raw} exceeds 127"
        )));
    }
    Ok(raw)
}

/// Parse an IP Reachability Information value: Prefix Length + prefix octets.
fn parse_ip_prefix_from_bytes(data: &[u8], is_ipv6: bool) -> Result<NetworkPrefix, ParserError> {
    if data.is_empty() {
        return Err(ParserError::TruncatedMsg(
            "Empty IP Reachability Information TLV".to_string(),
        ));
    }

    let prefix_len = data[0];
    let max_len = if is_ipv6 { 128 } else { 32 };
    if prefix_len > max_len {
        return Err(ParserError::ParseError(format!(
            "IP Reachability prefix length {prefix_len} is invalid for {}",
            if is_ipv6 { "IPv6" } else { "IPv4" }
        )));
    }

    let needed_bytes = prefix_len.div_ceil(8) as usize;
    if data.len() != 1 + needed_bytes {
        return Err(ParserError::ParseError(format!(
            "IP Reachability TLV has {} value octet(s), expected 1 + {} for a /{prefix_len}",
            data.len(),
            needed_bytes
        )));
    }
    let addr_bytes = &data[1..];

    // RFC 9552 §5.2.3.2: trailing bits after the prefix length MUST be zero.
    let rem = prefix_len % 8;
    if rem != 0 {
        let mask = (1u8 << (8 - rem)) - 1;
        if addr_bytes[needed_bytes - 1] & mask != 0 {
            return Err(ParserError::ParseError(format!(
                "IP Reachability /{prefix_len} has non-zero trailing bits"
            )));
        }
    }

    if is_ipv6 {
        let mut ipv6_bytes = [0u8; 16];
        ipv6_bytes[..needed_bytes].copy_from_slice(addr_bytes);
        let addr = Ipv6Addr::from(ipv6_bytes);
        let ipnet = ipnet::Ipv6Net::new(addr, prefix_len)
            .map_err(|_| ParserError::ParseError("Invalid IPv6 prefix".to_string()))?;
        Ok(NetworkPrefix::new(ipnet::IpNet::V6(ipnet), None))
    } else {
        let mut ipv4_bytes = [0u8; 4];
        ipv4_bytes[..needed_bytes].copy_from_slice(addr_bytes);
        let addr = Ipv4Addr::from(ipv4_bytes);
        let ipnet = ipnet::Ipv4Net::new(addr, prefix_len)
            .map_err(|_| ParserError::ParseError("Invalid IPv4 prefix".to_string()))?;
        Ok(NetworkPrefix::new(ipnet::IpNet::V4(ipnet), None))
    }
}

/// Encode one RFC 9552 base NLRI (types 1-4).
///
/// Descriptor bindings validated for one BGP-LS NLRI body before it is written.
enum BgpLsBody<'a> {
    Node,
    Link {
        remote: &'a NodeDescriptor,
        link: &'a LinkDescriptor,
    },
    Prefix {
        prefix: &'a PrefixDescriptor,
        is_ipv6: bool,
    },
}

/// The caller writes the MP reserved octet and the AFI/SAFI/next-hop header;
/// this function writes the NLRI Type, Total NLRI Length, and payload.
pub fn encode_link_state_nlri(
    nlri: &LinkStateNlri,
    bytes: &mut BytesMut,
) -> Result<(), EncodingError> {
    let nlri_type = match nlri.nlri_type {
        NlriType::Node => 1u16,
        NlriType::Link => 2u16,
        NlriType::Ipv4TopologyPrefix => 3u16,
        NlriType::Ipv6TopologyPrefix => 4u16,
        other => {
            return Err(EncodingError::unencodable(
                "BGP-LS NLRI type",
                format!("{other:?} is not encoded by the base NLRI encoder"),
            ))
        }
    };
    ensure_encodable_protocol_id(nlri.protocol_id)?;

    // Reject descriptor combinations that would be silently dropped, and bind the descriptors
    // this NLRI type encodes so the body match below is exhaustive without re-checking.
    let body = match nlri.nlri_type {
        NlriType::Node => {
            if nlri.remote_node_descriptors.is_some()
                || nlri.link_descriptors.is_some()
                || nlri.prefix_descriptors.is_some()
            {
                return Err(EncodingError::unencodable(
                    "BGP-LS Node NLRI",
                    "Node NLRI cannot carry remote/link/prefix descriptors",
                ));
            }
            BgpLsBody::Node
        }
        NlriType::Link => {
            if nlri.prefix_descriptors.is_some() {
                return Err(EncodingError::unencodable(
                    "BGP-LS Link NLRI",
                    "Link NLRI cannot carry prefix descriptors",
                ));
            }
            match (
                nlri.remote_node_descriptors.as_ref(),
                nlri.link_descriptors.as_ref(),
            ) {
                (Some(remote), Some(link)) => BgpLsBody::Link { remote, link },
                _ => {
                    return Err(EncodingError::unencodable(
                        "BGP-LS Link NLRI",
                        "Link NLRI requires local, remote, and link descriptors",
                    ))
                }
            }
        }
        NlriType::Ipv4TopologyPrefix | NlriType::Ipv6TopologyPrefix => {
            if nlri.remote_node_descriptors.is_some() || nlri.link_descriptors.is_some() {
                return Err(EncodingError::unencodable(
                    "BGP-LS Prefix NLRI",
                    "Prefix NLRI cannot carry remote/link descriptors",
                ));
            }
            match nlri.prefix_descriptors.as_ref() {
                Some(prefix) => BgpLsBody::Prefix {
                    prefix,
                    is_ipv6: nlri.nlri_type == NlriType::Ipv6TopologyPrefix,
                },
                None => {
                    return Err(EncodingError::unencodable(
                        "BGP-LS Prefix NLRI",
                        "Prefix NLRI requires prefix descriptors",
                    ))
                }
            }
        }
        _ => unreachable!("base BGP-LS NLRI type match"),
    };

    bytes.put_u16(nlri_type);
    with_u16_len(bytes, "BGP-LS NLRI length", |b| {
        b.put_u8(nlri.protocol_id as u8);
        b.put_u64(nlri.identifier);
        encode_node_descriptor_container(256, &nlri.local_node_descriptors, nlri.protocol_id, b)?;

        match body {
            BgpLsBody::Node => {}
            BgpLsBody::Link { remote, link } => {
                encode_node_descriptor_container(257, remote, nlri.protocol_id, b)?;
                encode_link_descriptor_sequence(link, nlri.protocol_id, b)?;
            }
            BgpLsBody::Prefix { prefix, is_ipv6 } => {
                encode_prefix_descriptor_sequence(prefix, is_ipv6, nlri.protocol_id, b)?;
            }
        }
        Ok(())
    })
}

fn ensure_encodable_protocol_id(protocol_id: ProtocolId) -> Result<(), EncodingError> {
    if protocol_id == ProtocolId::Reserved {
        return Err(EncodingError::unencodable(
            "BGP-LS Protocol-ID",
            "Reserved is not a valid Protocol-ID",
        ));
    }
    if !is_rfc9552_base_protocol(protocol_id) {
        return Err(EncodingError::unencodable(
            "BGP-LS Protocol-ID",
            format!("{protocol_id:?} is not encoded by the base NLRI encoder"),
        ));
    }
    Ok(())
}

fn encode_node_descriptor_container(
    tlv_type: u16,
    descriptor: &NodeDescriptor,
    protocol_id: ProtocolId,
    bytes: &mut BytesMut,
) -> Result<(), EncodingError> {
    let tlvs = node_descriptor_tlvs(descriptor, protocol_id)?;
    let value = encode_tlv_sequence(&tlvs, "BGP-LS Node Descriptor sub-TLV length")?;
    bytes.put_u16(tlv_type);
    put_u16_len_slice(bytes, "BGP-LS node descriptor length", &value)?;
    Ok(())
}

/// Build and validate the Node Descriptor sub-TLV set.
///
/// RFC 9552 §5.2.1.4: at most one instance of each sub-TLV type, including
/// unknown types. RFC 9552 §5.2.1.4 also makes the IGP Router-ID mandatory for
/// IS-IS, OSPF, Direct, and Static origins, with protocol-dependent lengths.
/// The model has no origination context beyond `protocol_id`, so an OSPF
/// Area-ID is not required here: it is mandatory only for area-scope LSAs.
fn node_descriptor_tlvs(
    descriptor: &NodeDescriptor,
    protocol_id: ProtocolId,
) -> Result<Vec<(u16, Vec<u8>)>, EncodingError> {
    let mut tlvs: Vec<(u16, Vec<u8>)> = Vec::new();
    if let Some(asn) = descriptor.autonomous_system {
        tlvs.push((
            u16::from(NodeDescriptorType::AutonomousSystem),
            asn.to_be_bytes().to_vec(),
        ));
    }
    if let Some(id) = descriptor.bgp_ls_identifier {
        tlvs.push((
            u16::from(NodeDescriptorType::BgpLsIdentifier),
            id.to_be_bytes().to_vec(),
        ));
    }
    if let Some(area) = descriptor.ospf_area_id {
        tlvs.push((
            u16::from(NodeDescriptorType::OspfAreaId),
            area.to_be_bytes().to_vec(),
        ));
    }
    if let Some(router_id) = &descriptor.igp_router_id {
        tlvs.push((
            u16::from(NodeDescriptorType::IgpRouterId),
            router_id.clone(),
        ));
    }
    for tlv in &descriptor.unknown_tlvs {
        validate_node_descriptor_raw_tlv(tlv)?;
        tlvs.push((tlv.tlv_type, tlv.value.clone()));
    }

    if tlvs.is_empty() {
        return Err(EncodingError::unencodable(
            "BGP-LS Node Descriptor",
            "a Node Descriptor needs at least one sub-TLV",
        ));
    }

    ensure_unique_descriptor_types(&tlvs, "BGP-LS Node Descriptor")?;
    ensure_igp_router_id(descriptor, protocol_id)?;

    sort_descriptor_tlvs(&mut tlvs);
    Ok(tlvs)
}

/// Validate a raw Node Descriptor sub-TLV that came from `unknown_tlvs`.
///
/// The IGP Router-ID is checked separately from the effective value so that a
/// typed or raw Router-ID is treated identically. Unknown types are opaque but
/// still covered by the uniqueness rule in `node_descriptor_tlvs`.
fn validate_node_descriptor_raw_tlv(tlv: &Tlv) -> Result<(), EncodingError> {
    let four_octet_types = [
        u16::from(NodeDescriptorType::AutonomousSystem),
        u16::from(NodeDescriptorType::BgpLsIdentifier),
        u16::from(NodeDescriptorType::OspfAreaId),
    ];
    if four_octet_types.contains(&tlv.tlv_type) && tlv.value.len() != 4 {
        return Err(EncodingError::unencodable(
            "BGP-LS Node Descriptor",
            format!(
                "sub-TLV type {} has length {}, expected 4",
                tlv.tlv_type,
                tlv.value.len()
            ),
        ));
    }
    Ok(())
}

/// RFC 9552 §5.2.1.4: the IGP Router-ID is mandatory when originating from
/// IS-IS, OSPF, Direct, or Static configuration, and its length and shape
/// depend on the protocol.
///
/// Reached only through `encode_link_state_nlri` ->
/// `encode_node_descriptor_container` -> `node_descriptor_tlvs`, after the
/// Table 2 Protocol-ID gate.
fn ensure_igp_router_id(
    descriptor: &NodeDescriptor,
    protocol_id: ProtocolId,
) -> Result<(), EncodingError> {
    let router_id = descriptor.igp_router_id.as_deref().or_else(|| {
        descriptor
            .unknown_tlvs
            .iter()
            .find(|tlv| tlv.tlv_type == u16::from(NodeDescriptorType::IgpRouterId))
            .map(|tlv| tlv.value.as_slice())
    });

    let Some(router_id) = router_id else {
        return Err(EncodingError::unencodable(
            "BGP-LS Node Descriptor",
            format!("IGP Router-ID is mandatory for Protocol-ID {protocol_id:?}"),
        ));
    };

    match protocol_id {
        ProtocolId::IsisL1 | ProtocolId::IsisL2 => match router_id.len() {
            6 => Ok(()),
            7 if router_id[6] != 0 => Ok(()),
            7 => Err(EncodingError::unencodable(
                "BGP-LS Node Descriptor",
                "IS-IS pseudonode IGP Router-ID must have a non-zero PSN identifier",
            )),
            len => Err(EncodingError::unencodable(
                "BGP-LS Node Descriptor",
                format!("IS-IS IGP Router-ID length {len} is not 6 or 7"),
            )),
        },
        ProtocolId::Ospfv2 | ProtocolId::Ospfv3 => match router_id.len() {
            4 | 8 => Ok(()),
            len => Err(EncodingError::unencodable(
                "BGP-LS Node Descriptor",
                format!("OSPF IGP Router-ID length {len} is not 4 or 8"),
            )),
        },
        // RFC 9552 §5.2.1.4 defines TLV 515 as opaque for Direct and Static:
        // the value SHOULD be an IPv4/IPv6 address and MAY be the IGP
        // Router-ID, so only an empty value is rejected.
        ProtocolId::Direct | ProtocolId::Static => {
            if router_id.is_empty() {
                Err(EncodingError::unencodable(
                    "BGP-LS Node Descriptor",
                    format!("{protocol_id:?} IGP Router-ID must not be empty"),
                ))
            } else {
                Ok(())
            }
        }
        ProtocolId::Reserved
        | ProtocolId::Bgp
        | ProtocolId::RsvpTe
        | ProtocolId::SegmentRouting => ensure_encodable_protocol_id(protocol_id),
    }
}

fn encode_link_descriptor_sequence(
    descriptor: &LinkDescriptor,
    protocol_id: ProtocolId,
    bytes: &mut BytesMut,
) -> Result<(), EncodingError> {
    let tlvs = link_descriptor_tlvs(descriptor, protocol_id)?;
    let sequence = encode_tlv_sequence(&tlvs, "BGP-LS Link Descriptor TLV length")?;
    bytes.extend_from_slice(&sequence);
    Ok(())
}

/// Build and validate the Link Descriptor TLV set.
///
/// Repeatable address TLVs are preserved. Singleton TLVs (258 and 263) and the
/// RFC 9552 §5.2.2 address/identifier combination rules are enforced before
/// any byte is handed back to the caller.
fn link_descriptor_tlvs(
    descriptor: &LinkDescriptor,
    protocol_id: ProtocolId,
) -> Result<Vec<(u16, Vec<u8>)>, EncodingError> {
    let mut tlvs: Vec<(u16, Vec<u8>)> = Vec::new();
    if let Some((local, remote)) = descriptor.link_local_remote_identifiers {
        let mut value = Vec::with_capacity(8);
        value.extend_from_slice(&local.to_be_bytes());
        value.extend_from_slice(&remote.to_be_bytes());
        tlvs.push((
            u16::from(LinkDescriptorType::LinkLocalRemoteIdentifiers),
            value,
        ));
    }
    for (descriptor_type, address) in [
        (
            LinkDescriptorType::Ipv4InterfaceAddress,
            descriptor.ipv4_interface_address.map(IpAddr::V4),
        ),
        (
            LinkDescriptorType::Ipv4NeighborAddress,
            descriptor.ipv4_neighbor_address.map(IpAddr::V4),
        ),
        (
            LinkDescriptorType::Ipv6InterfaceAddress,
            descriptor.ipv6_interface_address.map(IpAddr::V6),
        ),
        (
            LinkDescriptorType::Ipv6NeighborAddress,
            descriptor.ipv6_neighbor_address.map(IpAddr::V6),
        ),
    ] {
        if let Some(address) = address {
            let type_code = u16::from(descriptor_type);
            validate_descriptor_address(type_code, address)?;
            let octets = match address {
                IpAddr::V4(v4) => v4.octets().to_vec(),
                IpAddr::V6(v6) => v6.octets().to_vec(),
            };
            tlvs.push((type_code, octets));
        }
    }
    if let Some(mt_id) = descriptor.multi_topology_id {
        validate_descriptor_mt_id(mt_id, protocol_id, "Link")?;
        tlvs.push((
            u16::from(LinkDescriptorType::MultiTopologyId),
            mt_id.to_be_bytes().to_vec(),
        ));
    }
    for tlv in &descriptor.unknown_tlvs {
        validate_link_descriptor_raw_tlv(tlv, protocol_id)?;
        tlvs.push((tlv.tlv_type, tlv.value.clone()));
    }

    ensure_singleton_descriptor_types(
        &tlvs,
        &[
            u16::from(LinkDescriptorType::LinkLocalRemoteIdentifiers),
            u16::from(LinkDescriptorType::MultiTopologyId),
        ],
        "BGP-LS Link Descriptor",
    )?;

    // RFC 9552 §5.2.2 (Table 2 protocols): if interface/neighbor addresses are
    // present, the Link Local/Remote Identifiers TLV MUST NOT be included. An
    // extension protocol must be rejected at the NLRI Protocol-ID gate until
    // its descriptor rules are implemented.
    let has_identifiers = tlvs.iter().any(|(type_code, _)| {
        *type_code == u16::from(LinkDescriptorType::LinkLocalRemoteIdentifiers)
    });
    let has_addresses = tlvs.iter().any(|(type_code, _)| {
        (u16::from(LinkDescriptorType::Ipv4InterfaceAddress)
            ..=u16::from(LinkDescriptorType::Ipv6NeighborAddress))
            .contains(type_code)
    });
    if has_identifiers && has_addresses {
        return Err(EncodingError::unencodable(
            "BGP-LS Link Descriptor",
            "Link Local/Remote Identifiers and interface/neighbor addresses MUST NOT be combined",
        ));
    }

    sort_descriptor_tlvs(&mut tlvs);
    Ok(tlvs)
}

fn validate_link_descriptor_raw_tlv(
    tlv: &Tlv,
    protocol_id: ProtocolId,
) -> Result<(), EncodingError> {
    match tlv.tlv_type {
        t if t == u16::from(LinkDescriptorType::LinkLocalRemoteIdentifiers) => {
            if tlv.value.len() != 8 {
                return Err(EncodingError::unencodable(
                    "BGP-LS Link Descriptor",
                    format!(
                        "Link Local/Remote Identifiers length {} is not 8",
                        tlv.value.len()
                    ),
                ));
            }
        }
        t if t == u16::from(LinkDescriptorType::Ipv4InterfaceAddress)
            || t == u16::from(LinkDescriptorType::Ipv4NeighborAddress) =>
        {
            if tlv.value.len() != 4 {
                return Err(EncodingError::unencodable(
                    "BGP-LS Link Descriptor",
                    format!("IPv4 address TLV {t} length {} is not 4", tlv.value.len()),
                ));
            }
            let bytes = &tlv.value;
            validate_descriptor_address(
                t,
                IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])),
            )?;
        }
        t if t == u16::from(LinkDescriptorType::Ipv6InterfaceAddress)
            || t == u16::from(LinkDescriptorType::Ipv6NeighborAddress) =>
        {
            if tlv.value.len() != 16 {
                return Err(EncodingError::unencodable(
                    "BGP-LS Link Descriptor",
                    format!("IPv6 address TLV {t} length {} is not 16", tlv.value.len()),
                ));
            }
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&tlv.value);
            validate_descriptor_address(t, IpAddr::V6(Ipv6Addr::from(bytes)))?;
        }
        t if t == u16::from(LinkDescriptorType::MultiTopologyId) => {
            if tlv.value.len() != 2 {
                return Err(EncodingError::unencodable(
                    "BGP-LS Link Descriptor",
                    format!("Multi-Topology ID length {} is not 2", tlv.value.len()),
                ));
            }
            validate_descriptor_mt_id(
                u16::from_be_bytes([tlv.value[0], tlv.value[1]]),
                protocol_id,
                "Link",
            )?;
        }
        _ => {}
    }
    Ok(())
}

/// Reject IPv4/IPv6 link-local Link Descriptor addresses (RFC 9552 §5.2.2).
///
/// This is a Table 2 rule; an extension protocol must be rejected at the NLRI
/// Protocol-ID gate until its descriptor rules are implemented.
fn validate_descriptor_address(type_code: u16, address: IpAddr) -> Result<(), EncodingError> {
    if is_link_local_descriptor_addr(address) {
        return Err(EncodingError::unencodable(
            "BGP-LS Link Descriptor",
            format!(
                "TLV {type_code} carries link-local address {address}; RFC 9552 §5.2.2 forbids it"
            ),
        ));
    }
    Ok(())
}

fn encode_prefix_descriptor_sequence(
    descriptor: &PrefixDescriptor,
    is_ipv6: bool,
    protocol_id: ProtocolId,
    bytes: &mut BytesMut,
) -> Result<(), EncodingError> {
    let tlvs = prefix_descriptor_tlvs(descriptor, is_ipv6, protocol_id)?;
    let sequence = encode_tlv_sequence(&tlvs, "BGP-LS Prefix Descriptor TLV length")?;
    bytes.extend_from_slice(&sequence);
    Ok(())
}

/// Build and validate the Prefix Descriptor TLV set.
///
/// RFC 9552 §5.2.2.1 allows one MT-ID TLV with one MT-ID. The mandatory IP
/// Reachability TLV is unique and always emitted from the typed field, so a
/// raw TLV 265 is a duplicate.
fn prefix_descriptor_tlvs(
    descriptor: &PrefixDescriptor,
    is_ipv6: bool,
    protocol_id: ProtocolId,
) -> Result<Vec<(u16, Vec<u8>)>, EncodingError> {
    let Some(prefix) = &descriptor.ip_reachability_information else {
        return Err(EncodingError::unencodable(
            "BGP-LS Prefix NLRI",
            "IP Reachability Information is mandatory",
        ));
    };

    let mut tlvs: Vec<(u16, Vec<u8>)> = Vec::new();
    if let Some(mt_id) = descriptor.multi_topology_id {
        validate_descriptor_mt_id(mt_id, protocol_id, "Prefix")?;
        tlvs.push((
            u16::from(PrefixDescriptorType::MultiTopologyId),
            mt_id.to_be_bytes().to_vec(),
        ));
    }
    if let Some(route_type) = descriptor.ospf_route_type {
        validate_ospf_route_type(route_type)?;
        tlvs.push((
            u16::from(PrefixDescriptorType::OspfRouteType),
            vec![route_type],
        ));
    }
    tlvs.push((
        u16::from(PrefixDescriptorType::IpReachabilityInformation),
        encode_ip_prefix(prefix, is_ipv6)?,
    ));
    for tlv in &descriptor.unknown_tlvs {
        validate_prefix_descriptor_raw_tlv(tlv, is_ipv6, protocol_id)?;
        tlvs.push((tlv.tlv_type, tlv.value.clone()));
    }

    ensure_singleton_descriptor_types(
        &tlvs,
        &[
            u16::from(PrefixDescriptorType::MultiTopologyId),
            u16::from(PrefixDescriptorType::OspfRouteType),
            u16::from(PrefixDescriptorType::IpReachabilityInformation),
        ],
        "BGP-LS Prefix Descriptor",
    )?;

    sort_descriptor_tlvs(&mut tlvs);
    Ok(tlvs)
}

fn validate_prefix_descriptor_raw_tlv(
    tlv: &Tlv,
    is_ipv6: bool,
    protocol_id: ProtocolId,
) -> Result<(), EncodingError> {
    match tlv.tlv_type {
        t if t == u16::from(PrefixDescriptorType::MultiTopologyId) => {
            if tlv.value.len() != 2 {
                return Err(EncodingError::unencodable(
                    "BGP-LS Prefix Descriptor",
                    format!("Multi-Topology ID length {} is not 2", tlv.value.len()),
                ));
            }
            validate_descriptor_mt_id(
                u16::from_be_bytes([tlv.value[0], tlv.value[1]]),
                protocol_id,
                "Prefix",
            )?;
        }
        t if t == u16::from(PrefixDescriptorType::OspfRouteType) => {
            if tlv.value.len() != 1 {
                return Err(EncodingError::unencodable(
                    "BGP-LS Prefix Descriptor",
                    format!("OSPF Route Type length {} is not 1", tlv.value.len()),
                ));
            }
            validate_ospf_route_type(tlv.value[0])?;
        }
        t if t == u16::from(PrefixDescriptorType::IpReachabilityInformation) => {
            parse_ip_prefix_from_bytes(&tlv.value, is_ipv6).map_err(|error| {
                EncodingError::unencodable(
                    "BGP-LS Prefix Descriptor",
                    format!("raw IP Reachability Information is invalid: {error}"),
                )
            })?;
        }
        _ => {}
    }
    Ok(())
}

fn validate_ospf_route_type(route_type: u8) -> Result<(), EncodingError> {
    if is_valid_ospf_route_type(route_type) {
        Ok(())
    } else {
        Err(EncodingError::unencodable(
            "BGP-LS OSPF Route Type",
            format!("route type {route_type} is not one of the RFC 9552 values 1-6"),
        ))
    }
}

/// RFC 9552 §5.2.3.1: the route type is one of Intra-Area (1) through
/// NSSA 2 (6). Value 0 is an OSPFv2 Extended Prefix TLV sentinel, not a
/// BGP-LS route type.
fn is_valid_ospf_route_type(route_type: u8) -> bool {
    (1..=6).contains(&route_type)
}

/// Reject a duplicate descriptor type across typed fields and raw TLVs.
fn ensure_unique_descriptor_types(
    tlvs: &[(u16, Vec<u8>)],
    field: &'static str,
) -> Result<(), EncodingError> {
    for (index, (type_code, _)) in tlvs.iter().enumerate() {
        if tlvs[..index]
            .iter()
            .any(|(earlier, _)| earlier == type_code)
        {
            return Err(EncodingError::unencodable(
                field,
                format!("duplicate descriptor TLV type {type_code}"),
            ));
        }
    }
    Ok(())
}

/// Reject duplicates of descriptor types the specification makes singleton.
///
/// Unknown Link/Prefix Descriptor types are deliberately not covered: RFC 9552
/// does not say every unknown type is a singleton.
fn ensure_singleton_descriptor_types(
    tlvs: &[(u16, Vec<u8>)],
    singleton_types: &[u16],
    field: &'static str,
) -> Result<(), EncodingError> {
    for type_code in singleton_types {
        if tlvs.iter().filter(|(t, _)| t == type_code).count() > 1 {
            return Err(EncodingError::unencodable(
                field,
                format!("duplicate descriptor TLV type {type_code}"),
            ));
        }
    }
    Ok(())
}

/// RFC 9552 §5.1 canonical ordering: type, then length, then value.
fn sort_descriptor_tlvs(tlvs: &mut [(u16, Vec<u8>)]) {
    tlvs.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then(a.1.len().cmp(&b.1.len()))
            .then(a.1.cmp(&b.1))
    });
}

fn encode_tlv_sequence(
    tlvs: &[(u16, Vec<u8>)],
    field: &'static str,
) -> Result<BytesMut, EncodingError> {
    let mut out = BytesMut::new();
    for (type_code, value) in tlvs {
        out.put_u16(*type_code);
        put_u16_len_slice(&mut out, field, value)?;
    }
    Ok(out)
}

/// Validate a single MT-ID in a Link or Prefix Descriptor.
///
/// RFC 9552 §5.2.2.1: the upper four bits are reserved and MUST be zero when
/// originated; OSPF further restricts values to 0-127.
fn validate_descriptor_mt_id(
    value: u16,
    protocol_id: ProtocolId,
    descriptor: &str,
) -> Result<(), EncodingError> {
    if value & 0xF000 != 0 {
        return Err(EncodingError::unencodable(
            "BGP-LS MT-ID Descriptor",
            format!("{descriptor} Descriptor MT-ID {value:#06x} has non-zero reserved bits"),
        ));
    }
    if matches!(protocol_id, ProtocolId::Ospfv2 | ProtocolId::Ospfv3) && value > 127 {
        return Err(EncodingError::unencodable(
            "BGP-LS MT-ID Descriptor",
            format!("{descriptor} Descriptor OSPF MT-ID {value} exceeds 127"),
        ));
    }
    Ok(())
}

fn encode_ip_prefix(prefix: &NetworkPrefix, is_ipv6: bool) -> Result<Vec<u8>, EncodingError> {
    if prefix.path_id.is_some() {
        return Err(EncodingError::unencodable(
            "BGP-LS IP Reachability",
            "BGP-LS NLRI has no ADD-PATH identifier field in this model",
        ));
    }
    let (address, max_len, family_is_ipv6) = match &prefix.prefix {
        ipnet::IpNet::V4(net) => (net.addr().octets().to_vec(), 32u8, false),
        ipnet::IpNet::V6(net) => (net.addr().octets().to_vec(), 128u8, true),
    };
    if family_is_ipv6 != is_ipv6 {
        return Err(EncodingError::unencodable(
            "BGP-LS IP Reachability",
            "prefix family does not match the NLRI type",
        ));
    }
    let prefix_len = prefix.prefix.prefix_len();
    if prefix_len > max_len {
        return Err(EncodingError::unencodable(
            "BGP-LS IP Reachability",
            format!("prefix length {prefix_len} exceeds {max_len}"),
        ));
    }
    let needed = prefix_len.div_ceil(8) as usize;
    // RFC 9552 §5.2.3.2: the IP Prefix field is padded to an octet boundary
    // and any trailing bits MUST be zero. Reject noncanonical typed input
    // rather than emitting wire bytes that our own decoder raw-retains.
    // Host bits beyond the serialized octets are not part of the field and
    // therefore are not constrained here.
    let rem = prefix_len % 8;
    if rem != 0 {
        let mask = (1u8 << (8 - rem)) - 1;
        if address[needed - 1] & mask != 0 {
            return Err(EncodingError::unencodable(
                "BGP-LS IP Reachability",
                format!("IP Reachability /{prefix_len} has non-zero trailing bits"),
            ));
        }
    }
    let mut value = Vec::with_capacity(1 + needed);
    value.push(prefix_len);
    value.extend_from_slice(&address[..needed]);
    Ok(value)
}

/// Encode BGP Link-State attribute
pub fn encode_link_state_attribute(
    attr: &LinkStateAttribute,
    bytes: &mut BytesMut,
) -> Result<(), EncodingError> {
    let typed_tlvs = attr
        .node_attributes
        .iter()
        .map(|(attr_type, value)| (u16::from(*attr_type), value))
        .chain(
            attr.link_attributes
                .iter()
                .map(|(attr_type, value)| (u16::from(*attr_type), value)),
        )
        .chain(
            attr.prefix_attributes
                .iter()
                .map(|(attr_type, value)| (u16::from(*attr_type), value)),
        );

    for (type_code, value) in typed_tlvs {
        bytes.put_u16(type_code);
        put_u16_len_slice(bytes, "BGP-LS TLV value length", value)?;
    }

    // Encode unknown attributes
    for tlv in &attr.unknown_attributes {
        bytes.put_u16(tlv.tlv_type);
        put_u16_len_slice(bytes, "BGP-LS TLV value length", &tlv.value)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_node_descriptor_container() {
        let mut data = BytesMut::new();
        // Local Node Descriptors TLV (256), length = 16 (8 + 8).
        data.put_u16(256);
        data.put_u16(16);
        // AS Number TLV (512)
        data.put_u16(512);
        data.put_u16(4);
        data.put_u32(65001);
        // OSPF Area ID TLV (514)
        data.put_u16(514);
        data.put_u16(4);
        data.put_u32(0);

        let mut bytes = data.freeze();
        let result =
            parse_node_descriptor_container(&mut bytes, 256, "Local Node Descriptors").unwrap();

        assert_eq!(result.autonomous_system, Some(65001));
        assert_eq!(result.ospf_area_id, Some(0));
        assert!(bytes.is_empty());
    }

    #[test]
    fn test_parse_link_descriptor_sequence() {
        let mut data = BytesMut::new();
        // Link Local/Remote Identifiers TLV (258), no outer container length.
        data.put_u16(258);
        data.put_u16(8);
        data.put_u32(1); // Local ID
        data.put_u32(2); // Remote ID

        let mut bytes = data.freeze();
        let result = parse_link_descriptor_sequence(&mut bytes, ProtocolId::Ospfv2).unwrap();

        assert_eq!(result.link_local_remote_identifiers, Some((1, 2)));
        assert!(bytes.is_empty());
    }

    #[test]
    fn test_parse_link_descriptor_repeated_addresses() {
        let mut data = BytesMut::new();
        for address in [[10, 0, 0, 1], [10, 0, 0, 2]] {
            data.put_u16(259);
            data.put_u16(4);
            data.put_slice(&address);
        }
        data.put_u16(260);
        data.put_u16(4);
        data.put_slice(&[10, 0, 0, 3]);

        let mut bytes = data.freeze();
        let result = parse_link_descriptor_sequence(&mut bytes, ProtocolId::Ospfv2).unwrap();

        assert_eq!(
            result.ipv4_interface_address,
            Some(Ipv4Addr::new(10, 0, 0, 1)),
            "the first instance populates the typed field"
        );
        assert_eq!(
            result.unknown_tlvs,
            vec![Tlv::new(259, vec![10, 0, 0, 2])],
            "later instances stay lossless under their original type"
        );
        assert_eq!(
            result.ipv4_neighbor_address,
            Some(Ipv4Addr::new(10, 0, 0, 3))
        );
    }

    #[test]
    fn test_parse_ip_prefix_from_bytes_uses_nlri_family() {
        // IPv4 /24
        let data = vec![24, 192, 168, 1];
        let result = parse_ip_prefix_from_bytes(&data, false).unwrap();
        match result.prefix {
            ipnet::IpNet::V4(net) => {
                assert_eq!(net.addr(), std::net::Ipv4Addr::new(192, 168, 1, 0));
                assert_eq!(net.prefix_len(), 24);
            }
            _ => panic!("Expected IPv4 prefix"),
        }

        // IPv6 /32: the prefix length alone would look like IPv4.
        let data = vec![32, 0x20, 0x01, 0x0d, 0xb8];
        let result = parse_ip_prefix_from_bytes(&data, true).unwrap();
        match result.prefix {
            ipnet::IpNet::V6(net) => {
                assert_eq!(net.prefix_len(), 32);
                assert_eq!(
                    net.addr(),
                    "2001:db8::".parse::<std::net::Ipv6Addr>().unwrap()
                );
            }
            _ => panic!("Expected IPv6 prefix"),
        }
    }

    #[test]
    fn test_link_state_next_hop_resolves_pair_by_scope() {
        // RFC 2545 pair in reverse wire order: the NLRI must carry the global address, not the
        // link-local address that arrives first
        let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let link_local: Ipv6Addr = "fe80::1".parse().unwrap();

        let nlri = parse_link_state_nlri(
            Bytes::new(),
            Afi::LinkState,
            Safi::LinkState,
            Some(NextHopAddress::Ipv6LinkLocal(link_local, global)),
            true,
            false,
        )
        .unwrap();

        assert_eq!(nlri.next_hop_addr(), std::net::IpAddr::V6(global));
        assert_eq!(
            nlri.next_hop,
            Some(NextHopAddress::Ipv6LinkLocal(link_local, global)),
            "the complete pair must remain in the model"
        );
        assert_eq!(
            nlri.next_hop.expect("next hop").link_local_addr(),
            Some(link_local)
        );
    }

    #[test]
    fn test_link_state_attribute_encoding() {
        let mut attr = LinkStateAttribute::new();
        attr.add_node_attribute(NodeAttributeType::NodeName, b"router1".to_vec());

        let mut encoded = BytesMut::new();
        encode_link_state_attribute(&attr, &mut encoded).unwrap();
        assert!(!encoded.is_empty());

        // Should contain the node name TLV
        // Type (1026) + Length (7) + "router1"
        assert!(encoded.len() >= 11);
    }

    #[test]
    fn test_decode_descriptor_mt_id_error_classes() {
        let reserved_mt_id = 0x1001u16.to_be_bytes();
        assert_eq!(
            decode_descriptor_mt_id(&reserved_mt_id, ProtocolId::IsisL1, "Link").unwrap(),
            1
        );
        assert_eq!(
            decode_descriptor_mt_id(&reserved_mt_id, ProtocolId::IsisL2, "Link").unwrap(),
            1
        );
        assert!(matches!(
            decode_descriptor_mt_id(&reserved_mt_id, ProtocolId::Ospfv2, "Link"),
            Err(ParserError::ParseError(_))
        ));
        assert!(matches!(
            decode_descriptor_mt_id(&reserved_mt_id, ProtocolId::Ospfv3, "Link"),
            Err(ParserError::ParseError(_))
        ));
        // The classification changes; the rendered warning text does not.
        for protocol_id in [ProtocolId::Direct, ProtocolId::Static] {
            match decode_descriptor_mt_id(&reserved_mt_id, protocol_id, "Link") {
                Err(ParserError::Unsupported(reason)) => assert_eq!(
                    reason,
                    "Link Descriptor Multi-Topology ID 0x1001 has non-zero reserved bits"
                ),
                other => panic!("{protocol_id:?}: expected Unsupported, got {other:?}"),
            }
        }
    }

    #[test]
    fn encode_link_state_nlri_bodies_and_descriptor_checks() {
        use std::str::FromStr;

        let local = NodeDescriptor {
            autonomous_system: Some(65001),
            igp_router_id: Some(vec![0, 0, 0, 0, 0, 1]),
            ..Default::default()
        };
        let remote = NodeDescriptor {
            autonomous_system: Some(65002),
            igp_router_id: Some(vec![0, 0, 0, 0, 0, 2]),
            ..Default::default()
        };
        let mut node = LinkStateNlri::new_node_nlri(ProtocolId::IsisL2, 1, local.clone());
        assert!(encode_link_state_nlri(&node, &mut BytesMut::new()).is_ok());

        let link = LinkStateNlri::new_link_nlri(
            ProtocolId::IsisL2,
            2,
            local.clone(),
            remote,
            LinkDescriptor {
                link_local_remote_identifiers: Some((1, 2)),
                ..Default::default()
            },
        );
        assert!(encode_link_state_nlri(&link, &mut BytesMut::new()).is_ok());

        let prefix4 = LinkStateNlri::new_prefix_nlri(
            NlriType::Ipv4TopologyPrefix,
            ProtocolId::IsisL2,
            3,
            local.clone(),
            PrefixDescriptor {
                ip_reachability_information: Some(NetworkPrefix::from_str("10.0.0.0/24").unwrap()),
                ..Default::default()
            },
        );
        assert!(encode_link_state_nlri(&prefix4, &mut BytesMut::new()).is_ok());

        let prefix6 = LinkStateNlri::new_prefix_nlri(
            NlriType::Ipv6TopologyPrefix,
            ProtocolId::IsisL2,
            4,
            local,
            PrefixDescriptor {
                ip_reachability_information: Some(
                    NetworkPrefix::from_str("2001:db8::/32").unwrap(),
                ),
                ..Default::default()
            },
        );
        assert!(encode_link_state_nlri(&prefix6, &mut BytesMut::new()).is_ok());

        let rejected = |nlri: &LinkStateNlri| {
            matches!(
                encode_link_state_nlri(nlri, &mut BytesMut::new()),
                Err(EncodingError::Unencodable { .. })
            )
        };

        let mut bad = link.clone();
        bad.remote_node_descriptors = None;
        assert!(rejected(&bad));
        let mut bad = link.clone();
        bad.link_descriptors = None;
        assert!(rejected(&bad));
        let mut bad = link.clone();
        bad.prefix_descriptors = Some(PrefixDescriptor::default());
        assert!(rejected(&bad));

        let mut bad = prefix4.clone();
        bad.prefix_descriptors = None;
        assert!(rejected(&bad));
        let mut bad = prefix4;
        bad.link_descriptors = Some(LinkDescriptor::default());
        assert!(rejected(&bad));

        node.prefix_descriptors = Some(PrefixDescriptor::default());
        assert!(rejected(&node));
    }
}
