//! BGP Link-State attribute and RFC 9552 base NLRI parsing

use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::net::{Ipv4Addr, Ipv6Addr};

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
            Some(NextHopAddress::VpnIpv6(_, _))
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
        // an MP_REACH next hop can carry an RFC 2545 global + link-local pair; the NLRI keeps the
        // global half, as the MRT/raw and RIS Live elem paths do
        Nlri::new_link_state_reachable(next_hop.map(|nh| nh.global_addr()), safi, nlri_list)
    } else {
        Nlri::new_link_state_unreachable(safi, nlri_list)
    };

    Ok(nlri)
}

/// Parse a single Link-State NLRI entry.
///
/// Only the RFC 9552 base types are decoded. Types 5-7 and unknown/private
/// types are valid extensions but have no lossless typed model here, so they
/// return `Unsupported` and the enclosing MP attribute is raw-retained.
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
    let protocol_id = match protocol_raw {
        1..=9 => ProtocolId::from(protocol_raw),
        other => {
            return Err(ParserError::Unsupported(format!(
                "BGP-LS Protocol-ID {other} is not modeled"
            )))
        }
    };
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
                let link_desc = parse_link_descriptor_sequence(&mut data)?;
                (local_desc, Some(remote_desc), Some(link_desc), None)
            }
            NlriType::Ipv4TopologyPrefix | NlriType::Ipv6TopologyPrefix => {
                let local_desc =
                    parse_node_descriptor_container(&mut data, 256, "Local Node Descriptors")?;
                let is_ipv6 = nlri_type == NlriType::Ipv6TopologyPrefix;
                let prefix_desc = parse_prefix_descriptor_sequence(&mut data, is_ipv6)?;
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
    let mut seen_known: Vec<u16> = Vec::new();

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

        match NodeDescriptorType::from(sub_tlv_type) {
            NodeDescriptorType::AutonomousSystem => {
                mark_unique_known(&mut seen_known, sub_tlv_type, "Node Descriptor")?;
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
                mark_unique_known(&mut seen_known, sub_tlv_type, "Node Descriptor")?;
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
                mark_unique_known(&mut seen_known, sub_tlv_type, "Node Descriptor")?;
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
                mark_unique_known(&mut seen_known, sub_tlv_type, "Node Descriptor")?;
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

/// Parse the Link Descriptor TLV sequence (RFC 9552 §5.2.2).
///
/// There is no enclosing length field: the sequence runs to the end of the
/// bounded NLRI body. Unknown TLVs are preserved in `unknown_tlvs`. A
/// Multi-Topology ID TLV may carry multiple 2-octet IDs; the public model is
/// singular, so multi-ID TLVs are preserved raw rather than truncated.
fn parse_link_descriptor_sequence(data: &mut Bytes) -> Result<LinkDescriptor, ParserError> {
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
            LinkDescriptorType::Ipv4InterfaceAddress => {
                mark_unique_known(&mut seen_known, sub_tlv_type, "Link Descriptor")?;
                if sub_tlv_len != 4 {
                    return Err(ParserError::ParseError(format!(
                        "IPv4 Interface Address length {sub_tlv_len} is not 4"
                    )));
                }
                let bytes = sub_tlv_data.as_ref();
                link_desc.ipv4_interface_address =
                    Some(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]));
            }
            LinkDescriptorType::Ipv4NeighborAddress => {
                mark_unique_known(&mut seen_known, sub_tlv_type, "Link Descriptor")?;
                if sub_tlv_len != 4 {
                    return Err(ParserError::ParseError(format!(
                        "IPv4 Neighbor Address length {sub_tlv_len} is not 4"
                    )));
                }
                let bytes = sub_tlv_data.as_ref();
                link_desc.ipv4_neighbor_address =
                    Some(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]));
            }
            LinkDescriptorType::Ipv6InterfaceAddress => {
                mark_unique_known(&mut seen_known, sub_tlv_type, "Link Descriptor")?;
                if sub_tlv_len != 16 {
                    return Err(ParserError::ParseError(format!(
                        "IPv6 Interface Address length {sub_tlv_len} is not 16"
                    )));
                }
                let mut addr_bytes = [0u8; 16];
                addr_bytes.copy_from_slice(sub_tlv_data.as_ref());
                link_desc.ipv6_interface_address = Some(Ipv6Addr::from(addr_bytes));
            }
            LinkDescriptorType::Ipv6NeighborAddress => {
                mark_unique_known(&mut seen_known, sub_tlv_type, "Link Descriptor")?;
                if sub_tlv_len != 16 {
                    return Err(ParserError::ParseError(format!(
                        "IPv6 Neighbor Address length {sub_tlv_len} is not 16"
                    )));
                }
                let mut addr_bytes = [0u8; 16];
                addr_bytes.copy_from_slice(sub_tlv_data.as_ref());
                link_desc.ipv6_neighbor_address = Some(Ipv6Addr::from(addr_bytes));
            }
            LinkDescriptorType::MultiTopologyId => {
                if sub_tlv_len == 2 && link_desc.multi_topology_id.is_none() {
                    let bytes = sub_tlv_data.as_ref();
                    link_desc.multi_topology_id = Some(u16::from_be_bytes([bytes[0], bytes[1]]));
                } else if sub_tlv_len > 0 && sub_tlv_len % 2 == 0 {
                    // Multiple MT-IDs: preserve the original TLV losslessly.
                    link_desc
                        .unknown_tlvs
                        .push(Tlv::new(sub_tlv_type, sub_tlv_data.to_vec()));
                } else {
                    return Err(ParserError::ParseError(format!(
                        "Multi-Topology ID length {sub_tlv_len} is not a positive multiple of 2"
                    )));
                }
            }
            _ => {
                link_desc
                    .unknown_tlvs
                    .push(Tlv::new(sub_tlv_type, sub_tlv_data.to_vec()));
            }
        }
    }

    Ok(link_desc)
}

/// Parse the Prefix Descriptor TLV sequence (RFC 9552 §5.2.3).
///
/// `is_ipv6` comes from the NLRI type (3 = IPv4, 4 = IPv6), not from the
/// prefix length: an IPv6 /32 and an IPv4 /32 are indistinguishable otherwise.
fn parse_prefix_descriptor_sequence(
    data: &mut Bytes,
    is_ipv6: bool,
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
                if sub_tlv_len == 2 && prefix_desc.multi_topology_id.is_none() {
                    let bytes = sub_tlv_data.as_ref();
                    prefix_desc.multi_topology_id = Some(u16::from_be_bytes([bytes[0], bytes[1]]));
                } else if sub_tlv_len > 0 && sub_tlv_len % 2 == 0 {
                    // Multiple MT-IDs: preserve the original TLV losslessly.
                    prefix_desc
                        .unknown_tlvs
                        .push(Tlv::new(sub_tlv_type, sub_tlv_data.to_vec()));
                } else {
                    return Err(ParserError::ParseError(format!(
                        "Multi-Topology ID length {sub_tlv_len} is not a positive multiple of 2"
                    )));
                }
            }
            PrefixDescriptorType::OspfRouteType => {
                mark_unique_known(&mut seen_known, sub_tlv_type, "Prefix Descriptor")?;
                if sub_tlv_len != 1 {
                    return Err(ParserError::ParseError(format!(
                        "OSPF Route Type length {sub_tlv_len} is not 1"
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
    if nlri.protocol_id == ProtocolId::Reserved {
        return Err(EncodingError::unencodable(
            "BGP-LS Protocol-ID",
            "Reserved is not a valid Protocol-ID",
        ));
    }

    // Reject descriptor combinations that would be silently dropped.
    match nlri.nlri_type {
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
        }
        NlriType::Link => {
            if nlri.remote_node_descriptors.is_none() || nlri.link_descriptors.is_none() {
                return Err(EncodingError::unencodable(
                    "BGP-LS Link NLRI",
                    "Link NLRI requires local, remote, and link descriptors",
                ));
            }
            if nlri.prefix_descriptors.is_some() {
                return Err(EncodingError::unencodable(
                    "BGP-LS Link NLRI",
                    "Link NLRI cannot carry prefix descriptors",
                ));
            }
        }
        NlriType::Ipv4TopologyPrefix | NlriType::Ipv6TopologyPrefix => {
            if nlri.prefix_descriptors.is_none() {
                return Err(EncodingError::unencodable(
                    "BGP-LS Prefix NLRI",
                    "Prefix NLRI requires prefix descriptors",
                ));
            }
            if nlri.remote_node_descriptors.is_some() || nlri.link_descriptors.is_some() {
                return Err(EncodingError::unencodable(
                    "BGP-LS Prefix NLRI",
                    "Prefix NLRI cannot carry remote/link descriptors",
                ));
            }
        }
        _ => unreachable!("base BGP-LS NLRI type match"),
    }

    bytes.put_u16(nlri_type);
    with_u16_len(bytes, "BGP-LS NLRI length", |b| {
        b.put_u8(nlri.protocol_id as u8);
        b.put_u64(nlri.identifier);
        encode_node_descriptor_container(256, &nlri.local_node_descriptors, b)?;

        match nlri.nlri_type {
            NlriType::Node => {}
            NlriType::Link => {
                let remote = nlri
                    .remote_node_descriptors
                    .as_ref()
                    .expect("Link descriptor check above");
                encode_node_descriptor_container(257, remote, b)?;
                let link = nlri
                    .link_descriptors
                    .as_ref()
                    .expect("Link descriptor check above");
                encode_link_descriptor_sequence(link, b)?;
            }
            NlriType::Ipv4TopologyPrefix | NlriType::Ipv6TopologyPrefix => {
                let prefix = nlri
                    .prefix_descriptors
                    .as_ref()
                    .expect("Prefix descriptor check above");
                let is_ipv6 = nlri.nlri_type == NlriType::Ipv6TopologyPrefix;
                encode_prefix_descriptor_sequence(prefix, is_ipv6, b)?;
            }
            _ => unreachable!("base BGP-LS NLRI type match"),
        }
        Ok(())
    })
}

fn encode_node_descriptor_container(
    tlv_type: u16,
    descriptor: &NodeDescriptor,
    bytes: &mut BytesMut,
) -> Result<(), EncodingError> {
    if descriptor.autonomous_system.is_none()
        && descriptor.bgp_ls_identifier.is_none()
        && descriptor.ospf_area_id.is_none()
        && descriptor.igp_router_id.is_none()
        && descriptor.unknown_tlvs.is_empty()
    {
        return Err(EncodingError::unencodable(
            "BGP-LS Node Descriptor",
            "a Node Descriptor needs at least one sub-TLV",
        ));
    }
    bytes.put_u16(tlv_type);
    with_u16_len(bytes, "BGP-LS node descriptor length", |b| {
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
            tlvs.push((tlv.tlv_type, tlv.value.clone()));
        }
        // RFC 9552 §5.1: all NLRI TLVs ascending by type; same-type entries by
        // length then value. Known fields are unique; unknown TLVs may repeat.
        tlvs.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then(a.1.len().cmp(&b.1.len()))
                .then(a.1.cmp(&b.1))
        });
        for (type_code, value) in tlvs {
            b.put_u16(type_code);
            put_u16_len_slice(b, "BGP-LS Node Descriptor sub-TLV length", &value)?;
        }
        Ok(())
    })
}

fn encode_link_descriptor_sequence(
    descriptor: &LinkDescriptor,
    bytes: &mut BytesMut,
) -> Result<(), EncodingError> {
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
    if let Some(addr) = descriptor.ipv4_interface_address {
        tlvs.push((
            u16::from(LinkDescriptorType::Ipv4InterfaceAddress),
            addr.octets().to_vec(),
        ));
    }
    if let Some(addr) = descriptor.ipv4_neighbor_address {
        tlvs.push((
            u16::from(LinkDescriptorType::Ipv4NeighborAddress),
            addr.octets().to_vec(),
        ));
    }
    if let Some(addr) = descriptor.ipv6_interface_address {
        tlvs.push((
            u16::from(LinkDescriptorType::Ipv6InterfaceAddress),
            addr.octets().to_vec(),
        ));
    }
    if let Some(addr) = descriptor.ipv6_neighbor_address {
        tlvs.push((
            u16::from(LinkDescriptorType::Ipv6NeighborAddress),
            addr.octets().to_vec(),
        ));
    }
    if let Some(mt_id) = descriptor.multi_topology_id {
        tlvs.push((
            u16::from(LinkDescriptorType::MultiTopologyId),
            mt_id.to_be_bytes().to_vec(),
        ));
    }
    for tlv in &descriptor.unknown_tlvs {
        tlvs.push((tlv.tlv_type, tlv.value.clone()));
    }
    tlvs.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then(a.1.len().cmp(&b.1.len()))
            .then(a.1.cmp(&b.1))
    });
    for (type_code, value) in tlvs {
        bytes.put_u16(type_code);
        put_u16_len_slice(bytes, "BGP-LS Link Descriptor TLV length", &value)?;
    }
    Ok(())
}

fn encode_prefix_descriptor_sequence(
    descriptor: &PrefixDescriptor,
    is_ipv6: bool,
    bytes: &mut BytesMut,
) -> Result<(), EncodingError> {
    let Some(prefix) = &descriptor.ip_reachability_information else {
        return Err(EncodingError::unencodable(
            "BGP-LS Prefix NLRI",
            "IP Reachability Information is mandatory",
        ));
    };

    let mut tlvs: Vec<(u16, Vec<u8>)> = Vec::new();
    if let Some(mt_id) = descriptor.multi_topology_id {
        tlvs.push((
            u16::from(PrefixDescriptorType::MultiTopologyId),
            mt_id.to_be_bytes().to_vec(),
        ));
    }
    if let Some(route_type) = descriptor.ospf_route_type {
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
        tlvs.push((tlv.tlv_type, tlv.value.clone()));
    }
    tlvs.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then(a.1.len().cmp(&b.1.len()))
            .then(a.1.cmp(&b.1))
    });
    for (type_code, value) in tlvs {
        bytes.put_u16(type_code);
        put_u16_len_slice(bytes, "BGP-LS Prefix Descriptor TLV length", &value)?;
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
        let result = parse_link_descriptor_sequence(&mut bytes).unwrap();

        assert_eq!(result.link_local_remote_identifiers, Some((1, 2)));
        assert!(bytes.is_empty());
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
}
