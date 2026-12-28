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
        entry_type in prop::sample::select(vec![5u16, 11, 12, 13, 16, 32, 48]),
        subtype in any::<u16>(),
        body in prop::collection::vec(any::<u8>(), 0..256),
    ) {
        // A well-formed MRT common header whose body length matches the generated body, so the
        // framing layer accepts the record and the body decoder actually runs.
        let mut wire = Vec::with_capacity(12 + body.len());
        wire.extend_from_slice(&1_700_000_000u32.to_be_bytes());
        wire.extend_from_slice(&entry_type.to_be_bytes());
        wire.extend_from_slice(&subtype.to_be_bytes());
        wire.extend_from_slice(&(body.len() as u32).to_be_bytes());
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
