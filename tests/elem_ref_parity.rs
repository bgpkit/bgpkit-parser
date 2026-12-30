//! Parity and scope tests for `BgpkitParser::next_record_elems`.

use bgpkit_parser::models::{
    Afi, AsPath, AsPathSegment, Asn, AttrFlags, AttrType, AttributeValue, Attributes, Bgp4MpEnum,
    Bgp4MpMessage, Bgp4MpType, BgpElem, BgpMessage, BgpUpdateMessage, CommonHeader, Community,
    EntryType, ExtendedCommunity, ExtendedCommunityType, FlowSpecTrafficAction,
    FlowSpecTrafficMarking, FlowSpecTrafficRate, FourOctetAsExtCommunity, GeoPeerTable,
    Ipv4AddrExtCommunity, Ipv6AddrExtCommunity, LargeCommunity, LinkBandwidth, MacMobility,
    MetaCommunity, MrtMessage, MrtRecord, NetworkPrefix, NextHopAddress, Nlri, OpaqueExtCommunity,
    Origin, Peer, PeerIndexTable, RibAfiEntries, RibEntry, RouteDistinguisher, TableDumpMessage,
    TableDumpV2Message, TableDumpV2Type, TwoOctetAsExtCommunity,
};
use bgpkit_parser::{BgpkitParser, ElemRef};
use bytes::{BufMut, BytesMut};
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

fn flattened_as_path(elem: &BgpElem) -> Vec<Asn> {
    elem.as_path
        .as_ref()
        .map(|p| p.iter_segments().flatten().copied().collect())
        .unwrap_or_default()
}

fn assert_elem_parity(index: usize, elem: &BgpElem, view: &ElemRef<'_>) {
    assert_eq!(view.prefix(), elem.prefix, "elem #{index}: prefix mismatch");
    assert_eq!(
        view.peer_ip(),
        elem.peer_ip,
        "elem #{index}: peer_ip mismatch"
    );
    assert_eq!(
        view.peer_asn(),
        elem.peer_asn,
        "elem #{index}: peer_asn mismatch"
    );
    assert_eq!(
        view.timestamp(),
        elem.timestamp,
        "elem #{index}: timestamp mismatch"
    );
    assert_eq!(
        view.elem_type(),
        elem.elem_type,
        "elem #{index}: elem_type mismatch"
    );

    // AS_PATH: flat Vec<Asn> (with AS_SET expanded in wire order) + presence + segment structure.
    let path_view = view.as_path();
    assert_eq!(
        path_view.is_present(),
        elem.as_path.is_some(),
        "elem #{index}: as_path presence mismatch"
    );
    assert_eq!(
        path_view.to_vec(),
        flattened_as_path(elem),
        "elem #{index}: as_path Vec<Asn> mismatch"
    );
    assert_eq!(
        path_view.to_as_path(),
        elem.as_path,
        "elem #{index}: as_path segment structure mismatch"
    );

    // Origin ASNs: presence + exact ASN sequence.
    let origins_view = view.origin_asns();
    let origins_opt = origins_view.is_present().then(|| origins_view.to_vec());
    assert_eq!(
        origins_opt, elem.origin_asns,
        "elem #{index}: origin_asns mismatch"
    );
    assert_eq!(
        origins_view.len(),
        origins_opt.as_ref().map_or(0, Vec::len),
        "elem #{index}: origin_asns len mismatch"
    );

    // Communities: full decode in wire order through `iter()` (the accessor `to_bgp_elem` and
    // the filter use), per-family sequences, and the raw u32 word count the encoding implies.
    let comm_view = view.communities();
    let expected_communities: &[MetaCommunity] = elem.communities.as_deref().unwrap_or(&[]);
    let view_communities: Vec<MetaCommunity> = comm_view.iter().collect();
    assert_eq!(
        view_communities, expected_communities,
        "elem #{index}: communities mismatch"
    );

    let expected_plain: Vec<Community> = expected_communities
        .iter()
        .filter_map(|c| match c {
            MetaCommunity::Plain(v) => Some(*v),
            _ => None,
        })
        .collect();
    let expected_ext: Vec<ExtendedCommunity> = expected_communities
        .iter()
        .filter_map(|c| match c {
            MetaCommunity::Extended(v) => Some(*v),
            _ => None,
        })
        .collect();
    let expected_v6_ext: Vec<Ipv6AddrExtCommunity> = expected_communities
        .iter()
        .filter_map(|c| match c {
            MetaCommunity::Ipv6Extended(v) => Some(*v),
            _ => None,
        })
        .collect();
    let expected_large: Vec<LargeCommunity> = expected_communities
        .iter()
        .filter_map(|c| match c {
            MetaCommunity::Large(v) => Some(*v),
            _ => None,
        })
        .collect();

    let view_plain: Vec<Community> = view_communities
        .iter()
        .filter_map(|c| match c {
            MetaCommunity::Plain(v) => Some(*v),
            _ => None,
        })
        .collect();
    let view_ext: Vec<ExtendedCommunity> = view_communities
        .iter()
        .filter_map(|c| match c {
            MetaCommunity::Extended(v) => Some(*v),
            _ => None,
        })
        .collect();
    let view_v6_ext: Vec<Ipv6AddrExtCommunity> = view_communities
        .iter()
        .filter_map(|c| match c {
            MetaCommunity::Ipv6Extended(v) => Some(*v),
            _ => None,
        })
        .collect();
    let view_large: Vec<LargeCommunity> = view_communities
        .iter()
        .filter_map(|c| match c {
            MetaCommunity::Large(v) => Some(*v),
            _ => None,
        })
        .collect();

    assert_eq!(
        view_plain, expected_plain,
        "elem #{index}: plain communities mismatch"
    );
    assert_eq!(
        view_ext, expected_ext,
        "elem #{index}: extended communities mismatch"
    );
    assert_eq!(
        view_v6_ext, expected_v6_ext,
        "elem #{index}: ipv6 extended communities mismatch"
    );
    assert_eq!(
        view_large, expected_large,
        "elem #{index}: large communities mismatch"
    );

    // A plain, extended, IPv6 extended, and large community occupy 1, 2, 5, and 3 u32 words.
    let expected_words = expected_plain.len()
        + expected_ext.len() * 2
        + expected_v6_ext.len() * 5
        + expected_large.len() * 3;
    let view_words: usize = view_communities
        .iter()
        .map(|c| match c {
            MetaCommunity::Plain(_) => 1,
            MetaCommunity::Extended(_) => 2,
            MetaCommunity::Ipv6Extended(_) => 5,
            MetaCommunity::Large(_) => 3,
        })
        .sum();
    assert_eq!(
        view_words, expected_words,
        "elem #{index}: raw u32 words count mismatch"
    );

    // Scalar attributes.
    assert_eq!(
        view.next_hop(),
        elem.next_hop,
        "elem #{index}: next_hop mismatch"
    );
    assert_eq!(view.med(), elem.med, "elem #{index}: med mismatch");
    assert_eq!(
        view.local_pref(),
        elem.local_pref,
        "elem #{index}: local_pref mismatch"
    );
}

#[test]
fn rib_fixture_field_by_field_parity_with_into_elem_iter() {
    let url = "https://spaces.bgpkit.org/parser/rib-example-small.bz2";

    let mut owned_iter = BgpkitParser::new(url)
        .expect("open RIB fixture for owned iteration")
        .into_elem_iter();
    let mut view_parser =
        BgpkitParser::new(url).expect("open RIB fixture for borrowed element iteration");

    let mut idx = 0usize;
    let mut record_count = 0usize;
    while let Some(record) = view_parser.next_record_elems() {
        assert_eq!(record.header().entry_type, EntryType::TABLE_DUMP_V2);
        let declared_len = record.len();
        let mut yielded_in_record = 0usize;
        for elem_ref in record.iter() {
            let owned = owned_iter
                .next()
                .unwrap_or_else(|| panic!("next_record_elems yielded extra elem at #{idx}"));
            assert_elem_parity(idx, &owned, &elem_ref);
            idx += 1;
            yielded_in_record += 1;
        }
        assert_eq!(yielded_in_record, declared_len);
        record_count += 1;
    }

    assert!(
        owned_iter.next().is_none(),
        "into_elem_iter yielded more elems than next_record_elems after {idx} elems"
    );
    assert!(idx > 0 && record_count > 0);
}

/// Build a comprehensive in-memory `TABLE_DUMP_V2` stream exercising all RIB subtypes, segment
/// types (`AS_SET`, `AS_SEQUENCE`, confederation, empty iBGP, missing, and RFC 6793 `AS4_PATH`
/// merging), all community encodings (plain, extended subtypes, IPv6 extended, large), IPv4/IPv6
/// next-hop forms (including RFC 2545 global+link-local pairs in both orders and VPNv6), MED,
/// LOCAL_PREF, mid-file `PeerIndexTable` swaps, and `GeoPeerTable`.
fn build_exhaustive_rib_stream() -> Vec<u8> {
    let mut peer_table = PeerIndexTable::default();
    let p_v4 = peer_table
        .add_peer(Peer::new(
            Ipv4Addr::new(192, 0, 2, 1),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            Asn::new_32bit(64501),
        ))
        .unwrap();
    let p_v6 = peer_table
        .add_peer(Peer::new(
            Ipv4Addr::new(192, 0, 2, 2),
            IpAddr::V6(Ipv6Addr::from_str("2001:db8::1").unwrap()),
            Asn::new_16bit(64502),
        ))
        .unwrap();

    let pit_record = MrtRecord {
        common_header: CommonHeader {
            timestamp: 1_700_000_000,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP_V2,
            entry_subtype: TableDumpV2Type::PeerIndexTable as u16,
            length: 0,
        },
        message: MrtMessage::TableDumpV2Message(TableDumpV2Message::PeerIndexTable(peer_table)),
    };

    let geo_record = MrtRecord {
        common_header: CommonHeader {
            timestamp: 1_700_000_000,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP_V2,
            entry_subtype: TableDumpV2Type::GeoPeerTable as u16,
            length: 0,
        },
        message: MrtMessage::TableDumpV2Message(TableDumpV2Message::GeoPeerTable(
            GeoPeerTable::new(Ipv4Addr::new(192, 0, 2, 9), String::new(), 0.0, 0.0),
        )),
    };

    // Entry 1: AS_SEQUENCE + AS_SET + all community families + MED + LOCAL_PREF + NEXT_HOP.
    let mut attrs1 = Attributes::default();
    attrs1.add_attr(AttributeValue::Origin(Origin::IGP).into());
    attrs1.add_attr(
        AttributeValue::AsPath(AsPath::from_segments(vec![
            AsPathSegment::ConfedSequence(vec![Asn::new_32bit(65010)].into()),
            AsPathSegment::sequence([64501, 3356, 174]),
            AsPathSegment::set([13335, 15169, 8075]),
        ]))
        .into(),
    );
    attrs1.add_attr(AttributeValue::NextHop(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 254))).into());
    attrs1.add_attr(AttributeValue::MultiExitDiscriminator(420).into());
    attrs1.add_attr(AttributeValue::LocalPreference(250).into());
    attrs1.add_attr(
        AttributeValue::Communities(vec![
            Community::NoExport,
            Community::NoAdvertise,
            Community::NoExportSubConfed,
            Community::Custom(Asn::new_16bit(3356), 123),
        ])
        .into(),
    );
    attrs1.add_attr(
        AttributeValue::ExtendedCommunities(vec![
            ExtendedCommunity::TransitiveTwoOctetAs(TwoOctetAsExtCommunity {
                subtype: 0x02,
                global_admin: Asn::new_16bit(64501),
                local_admin: [0, 0, 0, 7],
            }),
            ExtendedCommunity::LinkBandwidth(LinkBandwidth {
                global_admin: 64501,
                bandwidth: 1250.5,
                transitive: true,
            }),
            ExtendedCommunity::FlowSpecTrafficRate(FlowSpecTrafficRate::new(64501, 500.0)),
            ExtendedCommunity::FlowSpecTrafficAction(FlowSpecTrafficAction::new(
                64501, true, false,
            )),
            ExtendedCommunity::FlowSpecTrafficMarking(FlowSpecTrafficMarking::new(64501, 46)),
            ExtendedCommunity::TransitiveIpv4Addr(Ipv4AddrExtCommunity {
                subtype: 0x02,
                global_admin: Ipv4Addr::new(203, 0, 113, 5),
                local_admin: [1, 2],
            }),
            ExtendedCommunity::TransitiveFourOctetAs(FourOctetAsExtCommunity {
                subtype: 0x02,
                global_admin: Asn::new_32bit(400_123),
                local_admin: [3, 4],
            }),
            ExtendedCommunity::TransitiveOpaque(OpaqueExtCommunity {
                subtype: 0x03,
                value: [9, 8, 7, 6, 5, 4],
            }),
            ExtendedCommunity::MacMobility(MacMobility {
                sticky: true,
                sequence: 99,
            }),
            ExtendedCommunity::Raw([0x99, 1, 2, 3, 4, 5, 6, 7]),
        ])
        .into(),
    );
    attrs1.add_attr(
        AttributeValue::Ipv6AddressSpecificExtendedCommunities(vec![Ipv6AddrExtCommunity {
            community_type: ExtendedCommunityType::TransitiveTwoOctetAs,
            subtype: 0x02,
            global_admin: Ipv6Addr::from_str("2001:db8::abcd").unwrap(),
            local_admin: [0x12, 0x34],
        }])
        .into(),
    );
    attrs1.add_attr(
        AttributeValue::LargeCommunities(vec![
            LargeCommunity::new(13335, [100, 200]),
            LargeCommunity::new(400_123, [1, 2]),
        ])
        .into(),
    );

    // Entry 2: Empty iBGP AS_PATH (present with 0 segments), missing MED & LOCAL_PREF, AS4_PATH merge.
    let mut attrs2 = Attributes::default();
    attrs2.add_attr(AttributeValue::Origin(Origin::EGP).into());
    attrs2.add_attr(
        AttributeValue::AsPath(AsPath::from_segments(vec![
            AsPathSegment::sequence([64501, 23456]),
            AsPathSegment::sequence([23456, 64499]),
        ]))
        .into(),
    );
    attrs2.add_attr(AttributeValue::As4Path(AsPath::from_sequence([400_001, 400_002])).into());
    attrs2.add_attr(AttributeValue::NextHop(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))).into());

    // Entry 3: Empty 0-segment AS_PATH (iBGP local route) + absent communities.
    let mut attrs3 = Attributes::default();
    attrs3.add_attr(AttributeValue::Origin(Origin::INCOMPLETE).into());
    attrs3.add_attr(AttributeValue::AsPath(AsPath::new()).into());
    attrs3.add_attr(AttributeValue::NextHop(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3))).into());

    let rib_v4 = MrtRecord {
        common_header: CommonHeader {
            timestamp: 1_700_000_001,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP_V2,
            entry_subtype: TableDumpV2Type::RibIpv4Unicast as u16,
            length: 0,
        },
        message: MrtMessage::TableDumpV2Message(TableDumpV2Message::RibAfi(RibAfiEntries {
            rib_type: TableDumpV2Type::RibIpv4Unicast,
            sequence_number: 1,
            prefix: NetworkPrefix::from_str("203.0.113.0/24").unwrap(),
            rib_entries: vec![
                RibEntry {
                    peer_index: p_v4,
                    originated_time: 1_699_999_900,
                    path_id: None,
                    attributes: attrs1,
                },
                RibEntry {
                    peer_index: p_v4,
                    originated_time: 1_699_999_901,
                    path_id: None,
                    attributes: attrs2,
                },
                RibEntry {
                    peer_index: p_v4,
                    originated_time: 1_699_999_902,
                    path_id: None,
                    attributes: attrs3,
                },
            ],
        })),
    };

    // IPv6 ADD-PATH RIB record with RFC 2545 reversed link-local + global pair in MP_REACH_NLRI.
    let mut attrs_v6 = Attributes::default();
    attrs_v6.add_attr(AttributeValue::Origin(Origin::IGP).into());
    attrs_v6.add_attr(AttributeValue::AsPath(AsPath::from_sequence([64502, 15169])).into());
    attrs_v6.add_attr(
        AttributeValue::MpReachNlri(Nlri {
            afi: Afi::Ipv6,
            safi: bgpkit_parser::models::Safi::Unicast,
            next_hop: Some(NextHopAddress::Ipv6LinkLocal(
                Ipv6Addr::from_str("fe80::1").unwrap(),
                Ipv6Addr::from_str("2001:db8::cafe").unwrap(),
            )),
            prefixes: vec![NetworkPrefix::from_str("2001:db8:100::/48").unwrap()],
            labeled_prefixes: None,
            link_state_nlris: None,
            flowspec_nlris: None,
            evpn_nlris: None,
            ct_nlris: None,
        })
        .into(),
    );

    // Also VPNv6 next-hop in MP_REACH_NLRI and missing AS_PATH.
    let mut attrs_v6_vpn = Attributes::default();
    attrs_v6_vpn.add_attr(AttributeValue::Origin(Origin::IGP).into());
    attrs_v6_vpn.add_attr(
        AttributeValue::MpReachNlri(Nlri {
            afi: Afi::Ipv6,
            safi: bgpkit_parser::models::Safi::Unicast,
            next_hop: Some(NextHopAddress::VpnIpv6(
                RouteDistinguisher([0, 1, 2, 3, 4, 5, 6, 7]),
                Ipv6Addr::from_str("2001:db8::beef").unwrap(),
            )),
            prefixes: vec![NetworkPrefix::from_str("2001:db8:100::/48").unwrap()],
            labeled_prefixes: None,
            link_state_nlris: None,
            flowspec_nlris: None,
            evpn_nlris: None,
            ct_nlris: None,
        })
        .into(),
    );

    let rib_v6 = MrtRecord {
        common_header: CommonHeader {
            timestamp: 1_700_000_002,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP_V2,
            entry_subtype: TableDumpV2Type::RibIpv6UnicastAddPath as u16,
            length: 0,
        },
        message: MrtMessage::TableDumpV2Message(TableDumpV2Message::RibAfi(RibAfiEntries {
            rib_type: TableDumpV2Type::RibIpv6UnicastAddPath,
            sequence_number: 2,
            prefix: NetworkPrefix::from_str("2001:db8:100::/48").unwrap(),
            rib_entries: vec![
                RibEntry {
                    peer_index: p_v6,
                    originated_time: 1_699_999_950,
                    path_id: Some(7),
                    attributes: attrs_v6,
                },
                RibEntry {
                    peer_index: p_v6,
                    originated_time: 1_699_999_951,
                    path_id: Some(8),
                    attributes: attrs_v6_vpn,
                },
            ],
        })),
    };

    let mut wire = Vec::new();
    for rec in [pit_record, geo_record, rib_v4, rib_v6] {
        wire.extend_from_slice(&rec.encode().unwrap());
    }
    wire
}

#[test]
fn exhaustive_rib_variants_parity_and_segment_views() {
    let wire = build_exhaustive_rib_stream();

    let owned_elems: Vec<BgpElem> = BgpkitParser::from_reader(Cursor::new(wire.clone()))
        .into_elem_iter()
        .collect();
    assert_eq!(owned_elems.len(), 5);

    let mut parser = BgpkitParser::from_reader(Cursor::new(wire));
    let mut idx = 0usize;
    while let Some(rec) = parser.next_record_elems() {
        for elem_ref in rec.iter() {
            assert_elem_parity(idx, &owned_elems[idx], &elem_ref);
            if idx == 0 {
                let segs: Vec<(u8, Vec<Asn>)> = elem_ref
                    .as_path()
                    .segments()
                    .map(|segment| match segment {
                        AsPathSegment::AsSequence(asns) => (2, asns.into_iter().collect()),
                        AsPathSegment::AsSet(asns) => (1, asns.into_iter().collect()),
                        AsPathSegment::ConfedSequence(asns) => (3, asns.into_iter().collect()),
                        AsPathSegment::ConfedSet(asns) => (4, asns.into_iter().collect()),
                    })
                    .collect();
                assert_eq!(
                    segs,
                    vec![
                        (3, vec![Asn::new_32bit(65010)]),
                        (
                            2,
                            vec![
                                Asn::new_32bit(64501),
                                Asn::new_32bit(3356),
                                Asn::new_32bit(174),
                            ]
                        ),
                        (
                            1,
                            vec![
                                Asn::new_32bit(13335),
                                Asn::new_32bit(15169),
                                Asn::new_32bit(8075),
                            ]
                        ),
                    ]
                );
                // Counts are of communities, not of the u32 words they are encoded in.
                let count = |want: fn(&MetaCommunity) -> bool| {
                    elem_ref.communities().iter().filter(want).count()
                };
                assert_eq!(count(|c| matches!(c, MetaCommunity::Plain(_))), 4);
                assert_eq!(count(|c| matches!(c, MetaCommunity::Extended(_))), 10);
                assert_eq!(count(|c| matches!(c, MetaCommunity::Large(_))), 2);
            }
            idx += 1;
        }
    }
    assert_eq!(idx, owned_elems.len());
}

#[test]
fn malformed_and_truncated_attributes_match_into_elem_iter() {
    let mut peer_table = PeerIndexTable::default();
    let p0 = peer_table
        .add_peer(Peer::new(
            Ipv4Addr::new(192, 0, 2, 1),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            Asn::new_32bit(64501),
        ))
        .unwrap();
    let pit_record = MrtRecord {
        common_header: CommonHeader {
            timestamp: 1_700_000_000,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP_V2,
            entry_subtype: TableDumpV2Type::PeerIndexTable as u16,
            length: 0,
        },
        message: MrtMessage::TableDumpV2Message(TableDumpV2Message::PeerIndexTable(peer_table)),
    };

    // Hand-craft a RIB entry with:
    // 1. Valid ORIGIN (IGP)
    // 2. Malformed AS_PATH (invalid segment type 9)
    // 3. Malformed COMMUNITIES (length 5, not a multiple of 4)
    // 4. Valid MED (777)
    // 5. Truncated trailing attribute (declares length 50 with 2 bytes left)
    let mut attr_bytes = BytesMut::new();
    attr_bytes.put_slice(&[
        AttrFlags::TRANSITIVE.bits(),
        u8::from(AttrType::ORIGIN),
        1,
        0,
    ]);
    attr_bytes.put_slice(&[
        AttrFlags::TRANSITIVE.bits(),
        u8::from(AttrType::AS_PATH),
        6,
        9, // invalid segment type
        1,
        0,
        0,
        0,
        1,
    ]);
    attr_bytes.put_slice(&[
        (AttrFlags::OPTIONAL | AttrFlags::TRANSITIVE).bits(),
        u8::from(AttrType::COMMUNITIES),
        5,
        1,
        2,
        3,
        4,
        5,
    ]);
    attr_bytes.put_slice(&[
        AttrFlags::OPTIONAL.bits(),
        u8::from(AttrType::MULTI_EXIT_DISCRIMINATOR),
        4,
        0,
        0,
        0x03,
        0x09,
    ]);
    attr_bytes.put_slice(&[
        (AttrFlags::OPTIONAL | AttrFlags::TRANSITIVE).bits(),
        u8::from(AttrType::LARGE_COMMUNITIES),
        50,
        0xAA,
        0xBB,
    ]);

    let mut rib_body = BytesMut::new();
    rib_body.put_u32(1); // seq
    rib_body.put_slice(&[24, 192, 0, 2]); // 192.0.2.0/24
    rib_body.put_u16(1); // 1 entry
    rib_body.put_u16(p0);
    rib_body.put_u32(1_700_000_010);
    rib_body.put_u16(attr_bytes.len() as u16);
    rib_body.put_slice(&attr_bytes);

    let rib_header = CommonHeader {
        timestamp: 1_700_000_010,
        microsecond_timestamp: None,
        entry_type: EntryType::TABLE_DUMP_V2,
        entry_subtype: TableDumpV2Type::RibIpv4Unicast as u16,
        length: rib_body.len() as u32,
    };

    let mut wire = pit_record.encode().unwrap().to_vec();
    wire.extend_from_slice(&rib_header.encode());
    wire.extend_from_slice(&rib_body);

    let owned: Vec<BgpElem> = BgpkitParser::from_reader(Cursor::new(wire.clone()))
        .into_elem_iter()
        .collect();
    assert_eq!(owned.len(), 1);

    let mut view_parser = BgpkitParser::from_reader(Cursor::new(wire));
    let rec = view_parser.next_record_elems().expect("one RIB record");
    let elem_ref = rec.iter().next().expect("one RIB entry");
    assert_elem_parity(0, &owned[0], &elem_ref);
    assert!(!elem_ref.as_path().is_present());
    assert!(elem_ref.communities().is_empty());
    assert_eq!(elem_ref.med(), Some(777));
    assert!(view_parser.next_record_elems().is_none());
}

#[test]
fn skips_non_rib_records_and_text_dumps() {
    // Updates file (BGP4MP) yields None.
    let mut updates_parser =
        BgpkitParser::new("tests/fixtures/ripe/rrc00/2000.03/updates.20000325.0345.gz").unwrap();
    assert!(updates_parser.next_record_elems().is_none());

    // Legacy TABLE_DUMP v1 file yields None.
    let mut v1_parser =
        BgpkitParser::new("tests/fixtures/ripe/rrc00/2000.01/bview.20000111.0032.gz").unwrap();
    assert!(v1_parser.next_record_elems().is_none());

    // Text-dump parser yields None.
    let text_dump = "BGP table version is 1, local router ID is 1.2.3.4, vrf id 0\n\
Default local pref 100, local AS 65001\n\n\
   Network          Next Hop            Metric LocPrf Weight Path\n\
*> 1.0.0.0/24       10.0.0.1                 0             0 13335 i\n";
    let mut text_parser = BgpkitParser::from_text_reader(text_dump.as_bytes()).unwrap();
    assert!(text_parser.next_record_elems().is_none());

    // Mixed stream: BGP4MP update before and after TABLE_DUMP_V2 RIB_AFI is skipped cleanly.
    let mut attrs = Attributes::default();
    attrs.add_attr(AttributeValue::Origin(Origin::IGP).into());
    attrs.add_attr(AttributeValue::AsPath(AsPath::from_sequence([65000])).into());
    attrs.add_attr(AttributeValue::NextHop(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))).into());
    let bgp4mp = MrtRecord {
        common_header: CommonHeader {
            timestamp: 1_700_000_000,
            microsecond_timestamp: None,
            entry_type: EntryType::BGP4MP,
            entry_subtype: Bgp4MpType::MessageAs4 as u16,
            length: 0,
        },
        message: MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(Bgp4MpMessage {
            msg_type: Bgp4MpType::MessageAs4,
            peer_asn: Asn::new_32bit(65000),
            local_asn: Asn::new_32bit(65001),
            interface_index: 0,
            peer_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            local_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            bgp_message: BgpMessage::Update(BgpUpdateMessage {
                withdrawn_prefixes: vec![],
                attributes: attrs.clone(),
                announced_prefixes: vec![NetworkPrefix::from_str("198.51.100.0/24").unwrap()],
            }),
        })),
    };
    let td_v1 = MrtRecord {
        common_header: CommonHeader {
            timestamp: 1_700_000_000,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP,
            entry_subtype: 1,
            length: 0,
        },
        message: MrtMessage::TableDumpMessage(TableDumpMessage {
            view_number: 0,
            sequence_number: 1,
            prefix: NetworkPrefix::from_str("198.51.100.0/24").unwrap(),
            status: 1,
            originated_time: 1_700_000_000,
            peer_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            peer_asn: Asn::new_16bit(65000),
            attributes: attrs,
        }),
    };

    let mut mixed = bgp4mp.encode().unwrap().to_vec();
    mixed.extend_from_slice(&build_exhaustive_rib_stream());
    mixed.extend_from_slice(&td_v1.encode().unwrap());

    // The AS4 update and the RIB slice are both served; the legacy TABLE_DUMP v1 record is the
    // only one this path cannot read, and it is skipped with a warning.
    let mut mixed_parser = BgpkitParser::from_reader(Cursor::new(mixed));
    let mut total_elems = 0usize;
    while let Some(rec) = mixed_parser.next_record_elems() {
        total_elems += rec.iter().count();
    }
    assert_eq!(total_elems, 6);
}

/// A parser with filters must not fall through to this path: it would hand back unfiltered
/// elements to a caller that asked for a filter, which is silent divergence from every other
/// iterator in the crate.
#[test]
fn filtered_parser_refuses_the_borrowed_path() {
    // A local fixture: this path returns before reading a byte, so the file only has to exist.
    let fixture = "tests/fixtures/routeviews/bview.slice.gz";
    let mut parser = BgpkitParser::new(fixture)
        .expect("open RIB fixture")
        .add_filter("prefix", "10.0.0.0/8")
        .expect("valid filter");
    assert!(
        parser.next_record_elems().is_none(),
        "a filtered parser must not return unfiltered borrowed elements"
    );
}

/// Attribute blocks whose bytes the typed model cannot express (a duplicate that the owned decoder
/// stores as raw bytes, an `ORIGIN` outside 0..=2) and a record whose declared entry count disagrees
/// with its body. Both paths must produce the same element for each.
#[test]
fn attribute_edge_cases_match_the_owned_path() {
    fn block(items: &[(u8, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (code, value) in items {
            out.push(0x40);
            out.push(*code);
            out.push(value.len() as u8);
            out.extend_from_slice(value);
        }
        out
    }
    fn as_path(segments: &[(u8, &[u32])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (segment_type, asns) in segments {
            out.push(*segment_type);
            out.push(asns.len() as u8);
            for asn in *asns {
                out.extend_from_slice(&asn.to_be_bytes());
            }
        }
        out
    }

    let mut peer_table = PeerIndexTable::default();
    let peer = peer_table
        .add_peer(Peer::new(
            Ipv4Addr::new(192, 0, 2, 1),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            Asn::new_32bit(64501),
        ))
        .unwrap();
    let pit = MrtRecord {
        common_header: CommonHeader {
            timestamp: 1_700_000_000,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP_V2,
            entry_subtype: TableDumpV2Type::PeerIndexTable as u16,
            length: 0,
        },
        message: MrtMessage::TableDumpV2Message(TableDumpV2Message::PeerIndexTable(peer_table)),
    }
    .encode()
    .unwrap()
    .to_vec();

    let valid_path = as_path(&[(2, &[64501, 15169])]);
    let mut bad_segment = vec![9u8, 1];
    bad_segment.extend_from_slice(&64501u32.to_be_bytes());
    // A valid NHC value: AFI 1, SAFI 1, IPv4 next hop 192.0.2.1, one BGPID TLV.
    let nhc = vec![
        0x00, 0x01, 0x01, 0x04, 0xc0, 0x00, 0x02, 0x01, 0x00, 0x03, 0x00, 0x08, 0xc0, 0x00, 0x02,
        0x09, 0x00, 0x00, 0xfd, 0xe8,
    ];

    let cases: Vec<(&str, Vec<u8>, u16, usize)> = vec![
        (
            "duplicate ORIGIN, the second out of range",
            block(&[(1, &[0]), (1, &[99]), (2, &valid_path)]),
            1,
            1,
        ),
        (
            "ORIGIN outside 0..=2",
            block(&[(1, &[3]), (2, &valid_path)]),
            1,
            1,
        ),
        (
            "valid AS_PATH followed by an invalid segment type",
            block(&[(1, &[0]), (2, &valid_path), (2, &bad_segment)]),
            1,
            1,
        ),
        (
            "typed NHC is not kept in unknown",
            block(&[(1, &[0]), (2, &valid_path), (39, &nhc)]),
            1,
            1,
        ),
        (
            "malformed NHC stays in unknown",
            block(&[(1, &[0]), (2, &valid_path), (39, &[0x00, 0x01])]),
            1,
            1,
        ),
        (
            "declared two entries, one present",
            block(&[(1, &[0]), (2, &valid_path)]),
            2,
            1,
        ),
    ];

    for (index, (label, attrs, declared, present)) in cases.into_iter().enumerate() {
        let mut body = BytesMut::new();
        body.put_u32(1);
        body.put_slice(&[24, 203, 0, 113]);
        body.put_u16(declared);
        for _ in 0..present {
            body.put_u16(peer);
            body.put_u32(1_699_999_900);
            body.put_u16(attrs.len() as u16);
            body.put_slice(&attrs);
        }
        let header = CommonHeader {
            timestamp: 1_699_999_900,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP_V2,
            entry_subtype: TableDumpV2Type::RibIpv4Unicast as u16,
            length: body.len() as u32,
        };
        let mut wire = pit.clone();
        wire.extend_from_slice(&header.encode());
        wire.extend_from_slice(&body);

        let owned: Vec<BgpElem> = BgpkitParser::from_reader(Cursor::new(wire.clone()))
            .into_elem_iter()
            .collect();
        let mut view_parser = BgpkitParser::from_reader(Cursor::new(wire));
        let mut view_elems = Vec::new();
        while let Some(record) = view_parser.next_record_elems() {
            for elem_ref in record.iter() {
                view_elems.push(elem_ref.to_bgp_elem());
            }
        }

        assert_eq!(
            owned.len(),
            view_elems.len(),
            "case {index} ({label}): element count"
        );
        for (index, (elem, view)) in owned.iter().zip(view_elems.iter()).enumerate() {
            assert_eq!(
                (elem.origin, elem.as_path.as_ref().map(|p| p.to_string())),
                (view.origin, view.as_path.as_ref().map(|p| p.to_string())),
                "case {index} ({label}): origin and path"
            );
            assert_eq!(
                elem.unknown
                    .iter()
                    .flatten()
                    .map(|a| a.code)
                    .collect::<Vec<_>>(),
                view.unknown
                    .iter()
                    .flatten()
                    .map(|a| a.code)
                    .collect::<Vec<_>>(),
                "case {index} ({label}): attributes kept as unknown"
            );
        }
    }
}

/// A malformed `PEER_INDEX_TABLE` in the middle of a stream must leave the previous table in force on
/// both paths, so the records behind it still resolve their peers.
#[test]
fn a_malformed_peer_table_keeps_the_previous_one() {
    fn one_rib(peer: u16, timestamp: u32) -> Vec<u8> {
        let mut body = BytesMut::new();
        body.put_u32(1);
        body.put_slice(&[24, 203, 0, 113]);
        body.put_u16(1);
        body.put_u16(peer);
        body.put_u32(timestamp);
        body.put_u16(6);
        body.put_slice(&[0x40, 1, 1, 0, 0x40, 2, 0]);
        let header = CommonHeader {
            timestamp,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP_V2,
            entry_subtype: TableDumpV2Type::RibIpv4Unicast as u16,
            length: body.len() as u32,
        };
        let mut out = header.encode().to_vec();
        out.extend_from_slice(&body);
        out
    }

    let mut peer_table = PeerIndexTable::default();
    let peer = peer_table
        .add_peer(Peer::new(
            Ipv4Addr::new(192, 0, 2, 1),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            Asn::new_32bit(64501),
        ))
        .unwrap();
    let mut wire = MrtRecord {
        common_header: CommonHeader {
            timestamp: 1_700_000_000,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP_V2,
            entry_subtype: TableDumpV2Type::PeerIndexTable as u16,
            length: 0,
        },
        message: MrtMessage::TableDumpV2Message(TableDumpV2Message::PeerIndexTable(peer_table)),
    }
    .encode()
    .unwrap()
    .to_vec();
    wire.extend_from_slice(&one_rib(peer, 1_700_000_001));

    // A second table record whose body is three octets: no reader can decode it.
    let broken_body = [0u8; 3];
    let mut broken = CommonHeader {
        timestamp: 1_700_000_002,
        microsecond_timestamp: None,
        entry_type: EntryType::TABLE_DUMP_V2,
        entry_subtype: TableDumpV2Type::PeerIndexTable as u16,
        length: broken_body.len() as u32,
    }
    .encode()
    .to_vec();
    broken.extend_from_slice(&broken_body);
    wire.extend_from_slice(&broken);
    wire.extend_from_slice(&one_rib(peer, 1_700_000_003));

    let owned: Vec<BgpElem> = BgpkitParser::from_reader(Cursor::new(wire.clone()))
        .into_elem_iter()
        .collect();
    let mut view_parser = BgpkitParser::from_reader(Cursor::new(wire));
    let mut view_elems = Vec::new();
    while let Some(record) = view_parser.next_record_elems() {
        for elem_ref in record.iter() {
            view_elems.push(elem_ref.to_bgp_elem());
        }
    }

    assert_eq!(
        owned.len(),
        view_elems.len(),
        "the record behind a broken table still yields its element"
    );
    assert_eq!(owned.len(), 2, "both RIB records yield one element");
    for (index, (elem, view)) in owned.iter().zip(view_elems.iter()).enumerate() {
        assert_eq!(elem.prefix, view.prefix, "elem #{index}: prefix");
        assert_eq!(elem.peer_ip, view.peer_ip, "elem #{index}: peer");
        assert_eq!(elem.timestamp, view.timestamp, "elem #{index}: time");
    }
}

/// AS_PATH/AS4_PATH merge rules (RFC 6793 §4.2.3 and §6) must agree across the
/// owned element iterator, the borrowed `next_record_elems` view and the route
/// iterator: confederation segments in AS4_PATH are removed before the merge,
/// and a non-AS_TRANS AGGREGATOR makes the receiver ignore AS4_PATH.
#[test]
fn as4_path_confederation_and_aggregator_rules_match_on_all_paths() {
    fn rib_record(attrs: &[u8], timestamp: u32) -> Vec<u8> {
        let mut body = BytesMut::new();
        body.put_u32(1);
        body.put_slice(&[24, 203, 0, 113]);
        body.put_u16(1);
        body.put_u16(0);
        body.put_u32(timestamp);
        body.put_u16(attrs.len() as u16);
        body.put_slice(attrs);
        let header = CommonHeader {
            timestamp,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP_V2,
            entry_subtype: TableDumpV2Type::RibIpv4Unicast as u16,
            length: body.len() as u32,
        };
        let mut out = header.encode().to_vec();
        out.extend_from_slice(&body);
        out
    }

    // AS_PATH [23456]; AS4_PATH [CONFED_SEQUENCE 65010, AS_SEQUENCE 126976].
    let mut confed_attrs = vec![
        0x40, 1, 1, 0, // ORIGIN IGP
        0x40, 2, 6, 0x02, 0x01, 0x00, 0x00, 0x5b, 0xa0, // AS_PATH [23456]
        0x40, 3, 4, 192, 0, 2, 254, // NEXT_HOP
    ];
    confed_attrs.extend_from_slice(&[
        0xc0, 17, 12, // AS4_PATH
        0x03, 0x01, 0x00, 0x00, 0xfd, 0xf2, // CONFED_SEQUENCE 65010
        0x02, 0x01, 0x00, 0x01, 0xf0, 0x00, // AS_SEQUENCE 126976
    ]);

    // Same paths plus AGGREGATOR 65000 (not AS_TRANS) and AS4_AGGREGATOR:
    // RFC 6793 §4.2.3 says AS4_PATH is ignored only when both are present.
    let mut aggregator_attrs = confed_attrs.clone();
    aggregator_attrs.extend_from_slice(&[
        0xc0, 7, 8, 0x00, 0x00, 0xfd, 0xe8, 192, 0, 2, 1, // AGGREGATOR 65000
        0xc0, 18, 8, 0x00, 0x00, 0xfd, 0xe8, 192, 0, 2, 1, // AS4_AGGREGATOR 65000
    ]);

    let mut peer_table = PeerIndexTable::default();
    let _peer = peer_table
        .add_peer(Peer::new(
            Ipv4Addr::new(192, 0, 2, 1),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            Asn::new_32bit(64501),
        ))
        .unwrap();
    let mut wire = MrtRecord {
        common_header: CommonHeader {
            timestamp: 1_700_000_000,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP_V2,
            entry_subtype: TableDumpV2Type::PeerIndexTable as u16,
            length: 0,
        },
        message: MrtMessage::TableDumpV2Message(TableDumpV2Message::PeerIndexTable(peer_table)),
    }
    .encode()
    .unwrap()
    .to_vec();
    wire.extend_from_slice(&rib_record(&confed_attrs, 1_700_000_001));
    wire.extend_from_slice(&rib_record(&aggregator_attrs, 1_700_000_002));

    let owned: Vec<BgpElem> = BgpkitParser::from_reader(Cursor::new(wire.clone()))
        .into_elem_iter()
        .collect();
    let mut view_parser = BgpkitParser::from_reader(Cursor::new(wire.clone()));
    let mut view_elems = Vec::new();
    let mut view_index = 0usize;
    while let Some(record) = view_parser.next_record_elems() {
        for elem_ref in record.iter() {
            assert_elem_parity(view_index, &owned[view_index], &elem_ref);
            view_elems.push(elem_ref.to_bgp_elem());
            view_index += 1;
        }
    }
    let route_paths: Vec<Option<AsPath>> = BgpkitParser::from_reader(Cursor::new(wire))
        .into_route_iter()
        .map(|route| route.as_path.as_deref().cloned())
        .collect();

    assert_eq!(owned.len(), 2);
    assert_eq!(view_elems.len(), 2);
    assert_eq!(route_paths.len(), 2);
    for (index, (elem, view)) in owned.iter().zip(view_elems.iter()).enumerate() {
        assert_eq!(
            elem.as_path, view.as_path,
            "elem #{index}: owned and borrowed effective AS_PATH differ"
        );
    }
    // Confederation segment removed: the merged path is just [126976].
    let expected_confed = AsPath::from_segments(vec![AsPathSegment::sequence([126976])]);
    assert_eq!(owned[0].as_path.as_ref(), Some(&expected_confed));
    assert_eq!(view_elems[0].as_path.as_ref(), Some(&expected_confed));
    assert_eq!(route_paths[0].as_ref(), Some(&expected_confed));
    // Non-AS_TRANS AGGREGATOR: AS4_PATH ignored, AS_PATH [23456] taken as-is.
    let expected_aggregator = AsPath::from_segments(vec![AsPathSegment::sequence([23456])]);
    assert_eq!(owned[1].as_path.as_ref(), Some(&expected_aggregator));
    assert_eq!(view_elems[1].as_path.as_ref(), Some(&expected_aggregator));
    assert_eq!(route_paths[1].as_ref(), Some(&expected_aggregator));
}

/// Single AS_PATH with confederation segments after the first segment keeps
/// them in the borrowed iterator, matching `to_as_path()` and the owned path.
#[test]
fn multi_segment_confed_as_path_is_kept_on_borrowed_path() {
    fn rib_record(attrs: &[u8]) -> Vec<u8> {
        let mut body = BytesMut::new();
        body.put_u32(1);
        body.put_slice(&[24, 203, 0, 113]);
        body.put_u16(1);
        body.put_u16(0);
        body.put_u32(1_700_000_001);
        body.put_u16(attrs.len() as u16);
        body.put_slice(attrs);
        let header = CommonHeader {
            timestamp: 1_700_000_000,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP_V2,
            entry_subtype: TableDumpV2Type::RibIpv4Unicast as u16,
            length: body.len() as u32,
        };
        let mut out = header.encode().to_vec();
        out.extend_from_slice(&body);
        out
    }
    let mut attrs = vec![0x40, 1, 1, 0];
    // AS_PATH: CONFED_SEQUENCE(65001), CONFED_SET(65002), AS_SEQUENCE(64496).
    attrs.extend_from_slice(&[
        0x40, 2, 18, 0x03, 0x01, 0x00, 0x00, 0xfd, 0xe9, 0x04, 0x01, 0x00, 0x00, 0xfd, 0xea, 0x02,
        0x01, 0x00, 0x00, 0xfb, 0xf0,
    ]);
    attrs.extend_from_slice(&[0x40, 3, 4, 192, 0, 2, 254]);
    let mut peer_table = PeerIndexTable::default();
    peer_table
        .add_peer(Peer::new(
            Ipv4Addr::new(192, 0, 2, 1),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            Asn::new_32bit(64501),
        ))
        .unwrap();
    let mut wire = MrtRecord {
        common_header: CommonHeader {
            timestamp: 1_700_000_000,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP_V2,
            entry_subtype: TableDumpV2Type::PeerIndexTable as u16,
            length: 0,
        },
        message: MrtMessage::TableDumpV2Message(TableDumpV2Message::PeerIndexTable(peer_table)),
    }
    .encode()
    .unwrap()
    .to_vec();
    wire.extend_from_slice(&rib_record(&attrs));

    let owned: Vec<BgpElem> = BgpkitParser::from_reader(Cursor::new(wire.clone()))
        .into_elem_iter()
        .collect();
    let mut view_parser = BgpkitParser::from_reader(Cursor::new(wire));
    let mut checked = 0;
    while let Some(record) = view_parser.next_record_elems() {
        for (index, elem_ref) in record.iter().enumerate() {
            assert_elem_parity(index, &owned[index], &elem_ref);
            let path_view = elem_ref.as_path();
            let flat: Vec<Asn> = path_view.to_vec();
            let structure: Vec<Asn> = path_view
                .to_as_path()
                .unwrap()
                .iter_segments()
                .flatten()
                .copied()
                .collect();
            assert_eq!(flat, structure, "borrowed iter and to_as_path disagree");
            assert_eq!(
                flat,
                vec![
                    Asn::new_32bit(65001),
                    Asn::new_32bit(65002),
                    Asn::new_32bit(64496)
                ]
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 1);
}

/// AS4_PATH alone (no AS_PATH) is kept lossless in the attributes and its
/// confederation segments are removed consistently across all element paths.
#[test]
fn sole_as4_path_confederation_is_removed_on_all_paths() {
    fn rib_record(attrs: &[u8]) -> Vec<u8> {
        let mut body = BytesMut::new();
        body.put_u32(1);
        body.put_slice(&[24, 203, 0, 113]);
        body.put_u16(1);
        body.put_u16(0);
        body.put_u32(1_700_000_001);
        body.put_u16(attrs.len() as u16);
        body.put_slice(attrs);
        let header = CommonHeader {
            timestamp: 1_700_000_000,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP_V2,
            entry_subtype: TableDumpV2Type::RibIpv4Unicast as u16,
            length: body.len() as u32,
        };
        let mut out = header.encode().to_vec();
        out.extend_from_slice(&body);
        out
    }
    let mut attrs = vec![0x40, 1, 1, 0];
    // AS4_PATH only: CONFED_SEQUENCE(65010), AS_SEQUENCE(126976).
    attrs.extend_from_slice(&[
        0xc0, 17, 12, 0x03, 0x01, 0x00, 0x00, 0xfd, 0xf2, 0x02, 0x01, 0x00, 0x01, 0xf0, 0x00,
    ]);
    attrs.extend_from_slice(&[0x40, 3, 4, 192, 0, 2, 254]);
    let mut peer_table = PeerIndexTable::default();
    peer_table
        .add_peer(Peer::new(
            Ipv4Addr::new(192, 0, 2, 1),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            Asn::new_32bit(64501),
        ))
        .unwrap();
    let mut wire = MrtRecord {
        common_header: CommonHeader {
            timestamp: 1_700_000_000,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP_V2,
            entry_subtype: TableDumpV2Type::PeerIndexTable as u16,
            length: 0,
        },
        message: MrtMessage::TableDumpV2Message(TableDumpV2Message::PeerIndexTable(peer_table)),
    }
    .encode()
    .unwrap()
    .to_vec();
    wire.extend_from_slice(&rib_record(&attrs));

    let owned: Vec<BgpElem> = BgpkitParser::from_reader(Cursor::new(wire.clone()))
        .into_elem_iter()
        .collect();
    let mut view_parser = BgpkitParser::from_reader(Cursor::new(wire));
    while let Some(record) = view_parser.next_record_elems() {
        for (index, elem_ref) in record.iter().enumerate() {
            assert_elem_parity(index, &owned[index], &elem_ref);
            assert_eq!(
                elem_ref.as_path().to_vec(),
                vec![Asn::new_32bit(126976)],
                "confederation segment must be removed from the sole AS4_PATH"
            );
        }
    }
    assert_eq!(
        owned[0].as_path,
        Some(AsPath::from_segments(vec![AsPathSegment::sequence([
            126976
        ])]))
    );
}

/// RIB_GENERIC_ADDPATH entry attributes decode as ADD-PATH-enabled on the
/// borrowed view too: a full RFC 4760 MP_REACH_NLRI with ADD-PATH prefixes is
/// decoded (next hop + prefixes) instead of falling into `unknown`.
#[test]
fn rib_generic_addpath_mp_reach_matches_owned_paths() {
    let peer_table = {
        let mut t = PeerIndexTable::default();
        t.add_peer(Peer::new(
            Ipv4Addr::new(192, 0, 2, 1),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            Asn::new_32bit(64501),
        ))
        .unwrap();
        t
    };
    let mut peer_record = MrtRecord {
        common_header: CommonHeader {
            timestamp: 1_700_000_000,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP_V2,
            entry_subtype: TableDumpV2Type::PeerIndexTable as u16,
            length: 0,
        },
        message: MrtMessage::TableDumpV2Message(TableDumpV2Message::PeerIndexTable(peer_table)),
    }
    .encode()
    .unwrap()
    .to_vec();

    let mut attrs = vec![
        0x40, 1, 1, 0, // ORIGIN IGP
        0x40, 2, 6, 0x02, 0x01, 0x00, 0x00, 0xfb, 0xf0, // AS_PATH [64496]
    ];
    // MP_REACH_NLRI: AFI 2, SAFI 1, 16-byte next hop 2001:db8::fe, reserved,
    // ADD-PATH prefix (path id 42) 2001:db8::/32.
    let mut mp_value = vec![0x00, 0x02, 0x01, 0x10];
    let mut nh = [0u8; 16];
    nh[0] = 0x20;
    nh[1] = 0x01;
    nh[2] = 0x0d;
    nh[3] = 0xb8;
    nh[15] = 0xfe;
    mp_value.extend_from_slice(&nh);
    mp_value.push(0x00); // reserved
    mp_value.extend_from_slice(&42u32.to_be_bytes());
    mp_value.push(32);
    mp_value.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    attrs.push(0x80);
    attrs.push(14);
    attrs.push(mp_value.len() as u8);
    attrs.extend_from_slice(&mp_value);

    let mut body = BytesMut::new();
    body.put_u32(1); // sequence
    body.put_u16(2); // AFI IPv6
    body.put_u8(1); // SAFI Unicast
    body.put_u32(42); // NLRI ADD-PATH path id
    body.put_u8(32);
    body.put_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    body.put_u16(1); // entry count
    body.put_u16(0); // peer index
    body.put_u32(1_700_000_001);
    body.put_u16(attrs.len() as u16);
    body.put_slice(&attrs);
    let header = CommonHeader {
        timestamp: 1_700_000_000,
        microsecond_timestamp: None,
        entry_type: EntryType::TABLE_DUMP_V2,
        entry_subtype: TableDumpV2Type::RibGenericAddPath as u16,
        length: body.len() as u32,
    };
    peer_record.extend_from_slice(&header.encode());
    peer_record.extend_from_slice(&body);

    let owned: Vec<BgpElem> = BgpkitParser::from_reader(Cursor::new(peer_record.clone()))
        .into_elem_iter()
        .collect();
    assert_eq!(owned.len(), 1);
    let expected_next_hop = Some(IpAddr::V6("2001:db8::fe".parse().unwrap()));
    assert_eq!(owned[0].next_hop, expected_next_hop);
    assert!(
        owned[0].unknown.as_ref().is_none_or(|u| u.is_empty()),
        "owned path must decode MP_REACH_NLRI: {:?}",
        owned[0].unknown
    );

    let mut view_parser = BgpkitParser::from_reader(Cursor::new(peer_record));
    let mut checked = 0;
    while let Some(record) = view_parser.next_record_elems() {
        for elem_ref in record.iter() {
            assert_elem_parity(checked, &owned[checked], &elem_ref);
            assert_eq!(elem_ref.next_hop(), expected_next_hop);
            let borrowed = elem_ref.to_bgp_elem();
            assert_eq!(borrowed.next_hop, expected_next_hop);
            assert!(borrowed.unknown.as_ref().is_none_or(|u| u.is_empty()));
            checked += 1;
        }
    }
    assert_eq!(checked, 1);
}

/// ElemRef's AGGREGATOR scan follows the owned paths: only the first decodable
/// 8-octet AGGREGATOR counts (a malformed 6-octet one is skipped, a duplicate
/// after an AS_TRANS one does not suppress AS4_PATH).
#[test]
fn aggregator_scan_matches_owned_paths() {
    fn rib_record(attrs: &[u8], timestamp: u32) -> Vec<u8> {
        let mut body = BytesMut::new();
        body.put_u32(1);
        body.put_slice(&[24, 203, 0, 113]);
        body.put_u16(1);
        body.put_u16(0);
        body.put_u32(timestamp);
        body.put_u16(attrs.len() as u16);
        body.put_slice(attrs);
        let header = CommonHeader {
            timestamp,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP_V2,
            entry_subtype: TableDumpV2Type::RibIpv4Unicast as u16,
            length: body.len() as u32,
        };
        let mut out = header.encode().to_vec();
        out.extend_from_slice(&body);
        out
    }
    let base_attrs = |aggregator_extra: &[u8]| -> Vec<u8> {
        let mut a = vec![
            0x40, 1, 1, 0, // ORIGIN IGP
            0x40, 2, 6, 0x02, 0x01, 0x00, 0x00, 0x5b, 0xa0, // AS_PATH [23456]
            0x40, 3, 4, 192, 0, 2, 254, // NEXT_HOP
        ];
        a.extend_from_slice(&[
            0xc0, 17, 6, 0x02, 0x01, 0x00, 0x01, 0xf0, 0x00, // AS4_PATH [126976]
        ]);
        a.extend_from_slice(aggregator_extra);
        a
    };
    // Case 1: malformed 6-octet AGGREGATOR (65000) in a 4-octet-ASN record.
    let case_malformed = base_attrs(&[0xc0, 7, 6, 0xfd, 0xe8, 192, 0, 2, 1]);
    // Case 2: AGGREGATOR(AS_TRANS) then duplicate AGGREGATOR(65000).
    let mut dup = vec![0xc0, 7, 8, 0x00, 0x00, 0x5b, 0xa0, 192, 0, 2, 1];
    dup.extend_from_slice(&[0xc0, 7, 8, 0x00, 0x00, 0xfd, 0xe8, 192, 0, 2, 2]);
    let case_duplicate = base_attrs(&dup);

    let mut peer_table = PeerIndexTable::default();
    peer_table
        .add_peer(Peer::new(
            Ipv4Addr::new(192, 0, 2, 1),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            Asn::new_32bit(64501),
        ))
        .unwrap();
    let mut wire = MrtRecord {
        common_header: CommonHeader {
            timestamp: 1_700_000_000,
            microsecond_timestamp: None,
            entry_type: EntryType::TABLE_DUMP_V2,
            entry_subtype: TableDumpV2Type::PeerIndexTable as u16,
            length: 0,
        },
        message: MrtMessage::TableDumpV2Message(TableDumpV2Message::PeerIndexTable(peer_table)),
    }
    .encode()
    .unwrap()
    .to_vec();
    wire.extend_from_slice(&rib_record(&case_malformed, 1_700_000_001));
    wire.extend_from_slice(&rib_record(&case_duplicate, 1_700_000_002));

    let owned: Vec<BgpElem> = BgpkitParser::from_reader(Cursor::new(wire.clone()))
        .into_elem_iter()
        .collect();
    let mut view_parser = BgpkitParser::from_reader(Cursor::new(wire.clone()));
    let mut view_elems = Vec::new();
    let mut index = 0usize;
    while let Some(record) = view_parser.next_record_elems() {
        for elem_ref in record.iter() {
            assert_elem_parity(index, &owned[index], &elem_ref);
            view_elems.push(elem_ref.to_bgp_elem());
            index += 1;
        }
    }
    let route_paths: Vec<Option<AsPath>> = BgpkitParser::from_reader(Cursor::new(wire))
        .into_route_iter()
        .map(|route| route.as_path.as_deref().cloned())
        .collect();
    let expected = AsPath::from_segments(vec![AsPathSegment::sequence([126976])]);
    for (i, path) in [&owned[0].as_path, &owned[1].as_path]
        .into_iter()
        .enumerate()
    {
        assert_eq!(path.as_ref(), Some(&expected), "owned elem #{i}");
    }
    for (i, elem) in view_elems.iter().enumerate() {
        assert_eq!(elem.as_path.as_ref(), Some(&expected), "borrowed elem #{i}");
    }
    for (i, path) in route_paths.iter().enumerate() {
        assert_eq!(path.as_ref(), Some(&expected), "route elem #{i}");
    }
}
