//! RFC 8950 §3 MP_REACH_NLRI next-hop validation tests.
//!
//! The decoder picks the next-hop type from the Length of Next Hop Address
//! field alone. These tests lock that length-based decode for the families
//! RFC 8950 extends, and cover the validation warnings for next-hop lengths
//! and VPN-IPv6 route distinguishers the RFC does not allow for a family.

use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::messages::parse_bgp_update_message;
use bgpkit_parser::record_validation_warnings;
use bgpkit_parser::{BgpkitParser, DissectedDiagnosticEvent};
use bytes::Bytes;
use std::io::Cursor;
use std::net::Ipv6Addr;

fn bgp4mp_update_wire(attrs: &[u8]) -> Vec<u8> {
    let update_body = build_update(&[], attrs, &[]);
    let mut bgp_message = vec![0xff; 16];
    bgp_message.extend_from_slice(&((19 + update_body.len()) as u16).to_be_bytes());
    bgp_message.push(BgpMessageType::UPDATE as u8);
    bgp_message.extend_from_slice(&update_body);

    let mut body = Vec::new();
    body.extend_from_slice(&64496u32.to_be_bytes());
    body.extend_from_slice(&64497u32.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes());
    body.extend_from_slice(&1u16.to_be_bytes());
    body.extend_from_slice(&[192, 0, 2, 1]);
    body.extend_from_slice(&[192, 0, 2, 2]);
    body.extend_from_slice(&bgp_message);

    let header = CommonHeader {
        timestamp: 1_700_000_000,
        microsecond_timestamp: None,
        entry_type: EntryType::BGP4MP,
        entry_subtype: Bgp4MpType::MessageAs4 as u16,
        length: body.len() as u32,
    };
    let mut wire = header.encode().to_vec();
    wire.extend_from_slice(&body);
    wire
}

fn build_update(withdrawn: &[u8], attrs: &[u8], announced: &[u8]) -> Bytes {
    let mut msg = Vec::new();
    msg.extend_from_slice(&(withdrawn.len() as u16).to_be_bytes());
    msg.extend_from_slice(withdrawn);
    msg.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    msg.extend_from_slice(attrs);
    msg.extend_from_slice(announced);
    Bytes::from(msg)
}

fn origin_as_path_attrs() -> Vec<u8> {
    vec![
        0x40, 0x01, 0x01, 0x00, // ORIGIN = IGP
        0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0, // AS_PATH = [64496]
    ]
}

fn mp_reach_attr(afi: u16, safi: u8, next_hop: &[u8], nlri: &[u8]) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&afi.to_be_bytes());
    value.push(safi);
    value.push(next_hop.len() as u8);
    value.extend_from_slice(next_hop);
    value.push(0); // reserved
    value.extend_from_slice(nlri);
    let mut attr = vec![0x80, 0x0e, value.len() as u8];
    attr.extend_from_slice(&value);
    attr
}

fn parse_mp_reach(afi: u16, safi: u8, next_hop: &[u8], nlri: &[u8]) -> BgpUpdateMessage {
    let mut attrs = mp_reach_attr(afi, safi, next_hop, nlri);
    attrs.extend_from_slice(&origin_as_path_attrs());
    let msg = build_update(&[], &attrs, &[]);
    parse_bgp_update_message(msg, false, &AsnLength::Bits32).unwrap()
}

fn decoded_nlri(update: &BgpUpdateMessage) -> Nlri {
    update
        .attributes
        .iter()
        .find_map(|attr| match attr {
            AttributeValue::MpReachNlri(nlri) => Some(nlri.clone()),
            _ => None,
        })
        .expect("MP_REACH_NLRI decoded")
}

fn ipv6(addr: &str) -> Vec<u8> {
    addr.parse::<Ipv6Addr>().unwrap().octets().to_vec()
}

fn vpn_ipv6_24(rd: [u8; 8], addr: &str) -> Vec<u8> {
    let mut bytes = rd.to_vec();
    bytes.extend_from_slice(&ipv6(addr));
    bytes
}

fn vpn_ipv6_48(rd1: [u8; 8], addr: &str, rd2: [u8; 8], link_local: &str) -> Vec<u8> {
    let mut bytes = vpn_ipv6_24(rd1, addr);
    bytes.extend_from_slice(&rd2);
    bytes.extend_from_slice(&ipv6(link_local));
    bytes
}

#[test]
fn ipv4_families_decode_ipv6_next_hop_from_length_only() {
    let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let link_local: Ipv6Addr = "fe80::1".parse().unwrap();

    // AFI/SAFI <1/1>, <1/2>, <1/4>: length 16 and 32 mean IPv6 (RFC8950-3-1/2).
    for safi in [1u8, 2, 4] {
        let update = parse_mp_reach(1, safi, &ipv6("2001:db8::1"), &[]);
        let nlri = decoded_nlri(&update);
        assert_eq!(nlri.afi, Afi::Ipv4);
        assert_eq!(u8::from(nlri.safi), safi);
        assert_eq!(nlri.next_hop, Some(NextHopAddress::Ipv6(global)));
        assert!(
            update.attributes.validation_warnings().is_empty(),
            "unexpected warnings for AFI 1/SAFI {safi}: {:?}",
            update.attributes.validation_warnings()
        );

        let mut nh32 = ipv6("2001:db8::1");
        nh32.extend_from_slice(&ipv6("fe80::1"));
        let update = parse_mp_reach(1, safi, &nh32, &[]);
        let nlri = decoded_nlri(&update);
        assert_eq!(
            nlri.next_hop,
            Some(NextHopAddress::Ipv6LinkLocal(global, link_local))
        );
        assert!(update.attributes.validation_warnings().is_empty());
    }

    // Length 4 remains the IPv4 next hop for these families.
    let update = parse_mp_reach(1, 1, &[192, 0, 2, 1], &[]);
    assert_eq!(
        decoded_nlri(&update).next_hop,
        Some(NextHopAddress::Ipv4("192.0.2.1".parse().unwrap()))
    );
    assert!(update.attributes.validation_warnings().is_empty());
}

#[test]
fn vpn_families_accept_zero_rd_vpn_ipv6_next_hops() {
    let zero = [0u8; 8];
    let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let link_local: Ipv6Addr = "fe80::1".parse().unwrap();

    for safi in [128u8, 129] {
        // RFC8950-3-3: length 24 is a VPN-IPv6 next hop with a zero RD.
        let update = parse_mp_reach(1, safi, &vpn_ipv6_24(zero, "2001:db8::1"), &[]);
        let nlri = decoded_nlri(&update);
        assert_eq!(
            nlri.next_hop,
            Some(NextHopAddress::VpnIpv6(RouteDistinguisher(zero), global))
        );
        assert!(
            update.attributes.validation_warnings().is_empty(),
            "unexpected warnings for AFI 1/SAFI {safi}: {:?}",
            update.attributes.validation_warnings()
        );

        // Length 48 is the global + link-local VPN-IPv6 pair with zero RDs.
        let update = parse_mp_reach(
            1,
            safi,
            &vpn_ipv6_48(zero, "2001:db8::1", zero, "fe80::1"),
            &[],
        );
        assert_eq!(
            decoded_nlri(&update).next_hop,
            Some(NextHopAddress::VpnIpv6LinkLocal(
                RouteDistinguisher(zero),
                global,
                RouteDistinguisher(zero),
                link_local
            ))
        );
        assert!(update.attributes.validation_warnings().is_empty());
    }
}

#[test]
fn plain_ipv6_next_hop_for_vpn_safi_warns() {
    let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let link_local: Ipv6Addr = "fe80::1".parse().unwrap();

    for (safi, safi_enum) in [(128u8, Safi::MplsVpn), (129u8, Safi::MulticastVpn)] {
        // Length 16 still decodes losslessly as IPv6 and reports the finding.
        let update = parse_mp_reach(1, safi, &ipv6("2001:db8::1"), &[]);
        assert_eq!(
            decoded_nlri(&update).next_hop,
            Some(NextHopAddress::Ipv6(global))
        );
        let warning = BgpValidationWarning::InvalidMpReachNextHop {
            afi: Afi::Ipv4,
            safi: safi_enum,
            next_hop_length: 16,
        };
        assert_eq!(
            update.attributes.validation_warnings(),
            std::slice::from_ref(&warning)
        );
        assert_eq!(warning.code(), "invalid_mp_reach_next_hop");
        assert_eq!(warning.action(), ValidationAction::AfiSafiDisable);
        assert!(warning.to_string().contains("16"));
    }

    // Length 32 (IPv6 + link-local, no RD) is also the superseded encoding.
    let mut nh32 = ipv6("2001:db8::1");
    nh32.extend_from_slice(&ipv6("fe80::1"));
    let update = parse_mp_reach(1, 128, &nh32, &[]);
    assert_eq!(
        decoded_nlri(&update).next_hop,
        Some(NextHopAddress::Ipv6LinkLocal(global, link_local))
    );
    assert_eq!(
        update.attributes.validation_warnings(),
        &[BgpValidationWarning::InvalidMpReachNextHop {
            afi: Afi::Ipv4,
            safi: Safi::MplsVpn,
            next_hop_length: 32,
        }]
    );
}

#[test]
fn non_zero_rd_in_vpn_ipv6_next_hop_warns() {
    let rd1 = [0, 1, 2, 3, 4, 5, 6, 7];
    let rd2 = [8, 9, 10, 11, 12, 13, 14, 15];
    let zero = [0u8; 8];
    let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let link_local: Ipv6Addr = "fe80::1".parse().unwrap();

    // 24-octet next hop: the RD is preserved and flagged.
    let update = parse_mp_reach(1, 128, &vpn_ipv6_24(rd1, "2001:db8::1"), &[]);
    assert_eq!(
        decoded_nlri(&update).next_hop,
        Some(NextHopAddress::VpnIpv6(RouteDistinguisher(rd1), global))
    );
    let warning = BgpValidationWarning::VpnNextHopNonZeroRd {
        afi: Afi::Ipv4,
        safi: Safi::MplsVpn,
        link_local: false,
    };
    assert_eq!(
        update.attributes.validation_warnings(),
        std::slice::from_ref(&warning)
    );
    assert_eq!(warning.code(), "vpn_next_hop_nonzero_rd");
    assert_eq!(warning.action(), ValidationAction::AfiSafiDisable);

    // 48-octet next hop: only the non-zero link-local RD is flagged.
    let update = parse_mp_reach(
        1,
        129,
        &vpn_ipv6_48(zero, "2001:db8::1", rd2, "fe80::1"),
        &[],
    );
    assert_eq!(
        decoded_nlri(&update).next_hop,
        Some(NextHopAddress::VpnIpv6LinkLocal(
            RouteDistinguisher(zero),
            global,
            RouteDistinguisher(rd2),
            link_local
        ))
    );
    assert_eq!(
        update.attributes.validation_warnings(),
        &[BgpValidationWarning::VpnNextHopNonZeroRd {
            afi: Afi::Ipv4,
            safi: Safi::MulticastVpn,
            link_local: true,
        }]
    );

    // Both RDs non-zero: one warning per offending RD.
    let update = parse_mp_reach(
        1,
        129,
        &vpn_ipv6_48(rd1, "2001:db8::1", rd2, "fe80::1"),
        &[],
    );
    assert_eq!(
        update.attributes.validation_warnings(),
        &[
            BgpValidationWarning::VpnNextHopNonZeroRd {
                afi: Afi::Ipv4,
                safi: Safi::MulticastVpn,
                link_local: false,
            },
            BgpValidationWarning::VpnNextHopNonZeroRd {
                afi: Afi::Ipv4,
                safi: Safi::MulticastVpn,
                link_local: true,
            },
        ]
    );
}

#[test]
fn vpn_next_hop_for_non_vpn_ipv4_safi_warns() {
    let zero = [0u8; 8];

    let update = parse_mp_reach(1, 1, &vpn_ipv6_24(zero, "2001:db8::1"), &[]);
    assert!(matches!(
        decoded_nlri(&update).next_hop,
        Some(NextHopAddress::VpnIpv6(_, _))
    ));
    assert_eq!(
        update.attributes.validation_warnings(),
        &[BgpValidationWarning::InvalidMpReachNextHop {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            next_hop_length: 24,
        }]
    );

    let update = parse_mp_reach(
        1,
        2,
        &vpn_ipv6_48(zero, "2001:db8::1", zero, "fe80::1"),
        &[],
    );
    assert!(matches!(
        decoded_nlri(&update).next_hop,
        Some(NextHopAddress::VpnIpv6LinkLocal(_, _, _, _))
    ));
    assert_eq!(
        update.attributes.validation_warnings(),
        &[BgpValidationWarning::InvalidMpReachNextHop {
            afi: Afi::Ipv4,
            safi: Safi::Multicast,
            next_hop_length: 48,
        }]
    );
}

#[test]
fn validation_is_scoped_to_rfc8950_afi1_families() {
    let nonzero = [1u8; 8];

    // RFC 8950 §3 extends only AFI 1; AFI 2 next hops are left alone.
    let update = parse_mp_reach(2, 1, &ipv6("2001:db8::1"), &[]);
    assert!(update.attributes.validation_warnings().is_empty());

    let update = parse_mp_reach(2, 128, &vpn_ipv6_24(nonzero, "2001:db8::1"), &[]);
    assert!(matches!(
        decoded_nlri(&update).next_hop,
        Some(NextHopAddress::VpnIpv6(_, _))
    ));
    assert!(update.attributes.validation_warnings().is_empty());

    // SAFI 3 is not one of the families RFC 8950 §3 defines.
    let update = parse_mp_reach(1, 3, &ipv6("2001:db8::1"), &[]);
    assert!(update.attributes.validation_warnings().is_empty());
}

#[test]
fn diagnostic_record_warnings_include_rfc8950_finding() {
    let update = parse_mp_reach(1, 128, &ipv6("2001:db8::1"), &[]);
    let record = MrtRecord {
        common_header: CommonHeader {
            timestamp: 1_700_000_000,
            microsecond_timestamp: None,
            entry_type: EntryType::BGP4MP,
            entry_subtype: Bgp4MpType::MessageAs4 as u16,
            length: 0,
        },
        message: MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(Bgp4MpMessage {
            msg_type: Bgp4MpType::MessageAs4,
            peer_asn: Asn::new_32bit(64496),
            local_asn: Asn::new_32bit(64497),
            interface_index: 0,
            peer_ip: "192.0.2.1".parse().unwrap(),
            local_ip: "192.0.2.2".parse().unwrap(),
            bgp_message: BgpMessage::Update(update),
        })),
    };

    assert_eq!(
        record_validation_warnings(&record),
        vec![BgpValidationWarning::InvalidMpReachNextHop {
            afi: Afi::Ipv4,
            safi: Safi::MplsVpn,
            next_hop_length: 16,
        }]
    );
}

#[test]
fn zero_length_mp_reach_next_hop_is_flagged() {
    for safi in [1u8, 2, 4, 128, 129] {
        let update = parse_mp_reach(1, safi, &[], &[]);
        let warnings = update.attributes.validation_warnings();
        assert!(
            warnings.iter().any(|w| matches!(
                w,
                BgpValidationWarning::InvalidMpReachNextHop {
                    next_hop_length: 0,
                    ..
                }
            )),
            "safi {safi}: expected zero-length next-hop warning, got {warnings:?}"
        );
        assert_eq!(
            update.attributes.aggregate_validation_action(),
            ValidationAction::AfiSafiDisable
        );
    }
}

#[test]
fn dissection_anchors_invalid_next_hop_to_mp_reach_attribute() {
    let nh = vpn_ipv6_24([0u8; 8], "2001:db8::1"); // 24-octet VPN next hop on <1/1>
    let mut attrs = mp_reach_attr(1, 1, &nh, &[24, 203, 0, 113]);
    attrs.extend_from_slice(&origin_as_path_attrs());
    let wire = bgp4mp_update_wire(&attrs);
    let mut iter = BgpkitParser::from_reader(Cursor::new(wire))
        .into_diagnostic_iter()
        .with_dissection();
    match iter.next().expect("record") {
        DissectedDiagnosticEvent::Record { warnings, tree, .. } => {
            let mp_reach_span = tree.find("bgp.attr.14").expect("mp_reach node").span();
            let spanned = warnings
                .iter()
                .find(|sw| {
                    matches!(
                        sw.warning,
                        BgpValidationWarning::InvalidMpReachNextHop { .. }
                    )
                })
                .expect("expected InvalidMpReachNextHop warning");
            assert_eq!(spanned.span, mp_reach_span);
        }
        other => panic!("expected dissected record, got {other:?}"),
    }
}
