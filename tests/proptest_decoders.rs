//! Property tests for the decoders: arbitrary bytes never panic, and the attribute codec
//! re-encodes a decoded attribute section byte for byte.

use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::attributes::parse_attributes;
use bgpkit_parser::parser::bgp::messages::{parse_bgp_message, parse_bgp_update_message};
use bgpkit_parser::BgpkitParser;
use bytes::Bytes;
use proptest::prelude::*;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr};

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_mrt_bodies_never_panic_in_the_iterators(
        pair in prop::sample::select(VALID_MRT_HEADERS.to_vec()),
        body in prop::collection::vec(any::<u8>(), 0..256),
    ) {
        let (entry_type, subtype) = pair;
        // A well-formed MRT common header whose body length matches the generated body and a
        // subtype the body dispatcher accepts, so the framing layer and the body decoder run.
        let extended = matches!(entry_type, 17 | 33 | 49);
        let mut wire = Vec::with_capacity(16 + body.len());
        wire.extend_from_slice(&1_700_000_000u32.to_be_bytes());
        wire.extend_from_slice(&entry_type.to_be_bytes());
        wire.extend_from_slice(&subtype.to_be_bytes());
        let wire_length = if extended { 4 + body.len() } else { body.len() };
        wire.extend_from_slice(&(wire_length as u32).to_be_bytes());
        if extended {
            wire.extend_from_slice(&[0, 0, 0, 0]);
        }
        wire.extend_from_slice(&body);

        let parser = BgpkitParser::from_reader(Cursor::new(wire.clone()));
        let _ = parser.into_elem_iter().take(16).count();

        let parser = BgpkitParser::from_reader(Cursor::new(wire.clone()));
        let _ = parser.into_route_iter().take(16).count();

        let parser = BgpkitParser::from_reader(Cursor::new(wire.clone()));
        let _ = parser.into_fallible_elem_iter().take(16).count();

        let parser = BgpkitParser::from_reader(Cursor::new(wire));
        let _ = parser.into_record_iter().take(16).count();
    }

    #[test]
    fn arbitrary_bytes_never_panic_in_attribute_and_message_decoders(
        raw in prop::collection::vec(any::<u8>(), 0..512)
    ) {
        for asn_len in [AsnLength::Bits16, AsnLength::Bits32] {
            for add_path in [false, true] {
                let _ = parse_attributes(
                    Bytes::from(raw.clone()),
                    &asn_len,
                    add_path,
                    None,
                    None,
                    None,
                );
                let mut data = Bytes::from(raw.clone());
                let _ = parse_bgp_message(&mut data, add_path, &asn_len);
                let _ = parse_bgp_update_message(Bytes::from(raw.clone()), add_path, &asn_len);
            }
        }
    }

    #[test]
    fn attribute_section_reencodes_byte_for_byte(
        values in prop::collection::vec(arb_attribute_value(), 0..8)
    ) {
        let mut attributes = Attributes::default();
        for value in values {
            attributes.add_attr(value.into());
        }
        let encoded = attributes.encode(AsnLength::Bits32).unwrap();
        let decoded = parse_attributes(
            encoded.clone(),
            &AsnLength::Bits32,
            false,
            None,
            None,
            None,
        )
        .unwrap();
        prop_assert_eq!(
            decoded.iter().collect::<Vec<_>>(),
            attributes.iter().collect::<Vec<_>>()
        );
        let reencoded = decoded.encode(AsnLength::Bits32).unwrap();
        prop_assert_eq!(encoded, reencoded);
    }
}

/// (entry_type, subtype) pairs the MRT body dispatcher accepts, plus the ET framing-only types.
const VALID_MRT_HEADERS: &[(u16, u16)] = &[
    (5, 1), // BGP UPDATE
    (5, 3),
    (5, 5),
    (5, 6),
    (5, 7),
    (12, 1), // TABLE_DUMP
    (12, 2),
    (13, 1), // TABLE_DUMP_V2: PEER_INDEX_TABLE, the eight RIB subtypes and GEO_PEER_TABLE
    (13, 2),
    (13, 3),
    (13, 4),
    (13, 5),
    (13, 7),
    (13, 8),
    (13, 9),
    (13, 10),
    (13, 11),
    (16, 0), // BGP4MP
    (16, 1),
    (16, 4),
    (16, 5),
    (16, 6),
    (16, 7),
    (16, 8),
    (16, 9),
    (16, 10),
    (16, 11),
    (17, 0), // BGP4MP_ET (same subtypes)
    (17, 1),
    (17, 4),
    (17, 5),
    (17, 6),
    (17, 7),
    (17, 8),
    (17, 9),
    (17, 10),
    (17, 11),
    (33, 0), // ISIS_ET / OSPFv3_ET exercise the extended header and reach the unsupported arm
    (49, 0),
];

fn arb_attribute_value() -> impl Strategy<Value = AttributeValue> {
    prop_oneof![
        prop_oneof![
            Just(Origin::IGP),
            Just(Origin::EGP),
            Just(Origin::INCOMPLETE)
        ]
        .prop_map(AttributeValue::Origin),
        prop::collection::vec(1u32..=u32::MAX, 1..6)
            .prop_map(|asns| AttributeValue::AsPath(AsPath::from_sequence(asns))),
        any::<Ipv4Addr>().prop_map(|ip| AttributeValue::NextHop(IpAddr::V4(ip))),
        any::<u32>().prop_map(AttributeValue::MultiExitDiscriminator),
        any::<u32>().prop_map(AttributeValue::LocalPreference),
        prop::collection::vec(any::<u16>(), 0..6).prop_map(|codes| AttributeValue::Communities(
            codes
                .into_iter()
                .map(|code| Community::Custom(Asn::new_16bit(64512), code))
                .collect()
        )),
        prop::collection::vec((any::<u32>(), any::<u32>(), any::<u32>()), 0..4).prop_map(|items| {
            AttributeValue::LargeCommunities(
                items
                    .into_iter()
                    .map(|(a, b, c)| LargeCommunity {
                        global_admin: a,
                        local_data: [b, c],
                    })
                    .collect(),
            )
        }),
    ]
}
