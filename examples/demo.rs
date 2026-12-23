//! Offline BGP UPDATE walkthrough: build -> encode -> parse -> inspect -> re-encode.
//!
//! This example needs no network access, downloaded files, or arguments. It
//! hand-builds a small IPv4 UPDATE carrying ORIGIN, AS_PATH, NEXT_HOP, MED,
//! and COMMUNITIES, parses the wire bytes with the public parser API, prints
//! the resulting elements and RFC 7606 validation warnings, then re-encodes
//! the parsed message and reports the round-trip byte length.
//!
//! The AS_PATH deliberately contains AS 0 (RFC 7607), so parsing yields an
//! `as_path_contains_as0` warning with the `treat_as_withdraw` receiver action.
//!
//! Run with:
//! ```sh
//! cargo run --example demo
//! ```

use bgpkit_parser::models::{
    AsPath, AsPathSegment, Asn, AsnLength, AttributeValue, Attributes, BgpMessage,
    BgpUpdateMessage, Community, NetworkPrefix, Origin,
};
use bgpkit_parser::parser::bgp::parse_bgp_message;
use bgpkit_parser::Elementor;
use std::net::{IpAddr, Ipv4Addr};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // --- Build a BGP UPDATE with the typed model -------------------------
    let announced_prefix = NetworkPrefix::new("203.0.113.0/24".parse()?, None);
    let original = BgpUpdateMessage {
        withdrawn_prefixes: vec![],
        attributes: Attributes::from_iter(vec![
            AttributeValue::Origin(Origin::IGP),
            // Segment [64512, 0, 64496]: AS 0 is reserved and malformed.
            AttributeValue::AsPath(AsPath::from_segments(vec![AsPathSegment::sequence([
                64512u32, 0, 64496,
            ])])),
            AttributeValue::NextHop(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            AttributeValue::MultiExitDiscriminator(100),
            AttributeValue::Communities(vec![
                Community::NoExport,
                Community::Custom(Asn::new_32bit(64512), 100),
            ]),
        ]),
        announced_prefixes: vec![announced_prefix],
    };

    // Encode the message to BGP wire bytes (4-octet AS numbers).
    let wire = BgpMessage::Update(original).encode(AsnLength::Bits32)?;
    println!(
        "Built BGP UPDATE for 203.0.113.0/24: {} bytes on the wire",
        wire.len()
    );

    // --- Parse the bytes back with the public parser API -----------------
    let mut input = wire.clone();
    let parsed = parse_bgp_message(&mut input, false, &AsnLength::Bits32)?;
    let BgpMessage::Update(update) = &parsed else {
        return Err("encoded BGP UPDATE parsed as a non-UPDATE message".into());
    };

    println!("\nParsed attributes:");
    for value in &update.attributes {
        match value {
            AttributeValue::Origin(origin) => println!("  ORIGIN: {origin:?}"),
            AttributeValue::AsPath(path) => println!("  AS_PATH: {path}"),
            AttributeValue::NextHop(next_hop) => println!("  NEXT_HOP: {next_hop}"),
            AttributeValue::MultiExitDiscriminator(med) => println!("  MED: {med}"),
            AttributeValue::Communities(communities) => {
                let rendered: Vec<String> = communities.iter().map(ToString::to_string).collect();
                println!("  COMMUNITIES: {}", rendered.join(", "));
            }
            other => println!("  {:?}", other.attr_type()),
        }
    }

    // Convert the UPDATE into BgpElem records, as the MRT iterators do.
    let peer_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let peer_asn = Asn::new_32bit(64512);
    let elems = Elementor::bgp_to_elems(parsed.clone(), 1_700_000_000.0, &peer_ip, &peer_asn);
    println!("\nElements ({}):", elems.len());
    for elem in &elems {
        println!("  {elem}");
    }

    // --- Show RFC 7606 validation findings and receiver action -----------
    let warnings = update.attributes.validation_warnings();
    println!("\nRFC 7606 validation warnings ({}):", warnings.len());
    for warning in warnings {
        println!(
            "  [{}] {} -> action: {}",
            warning.code(),
            warning,
            warning.action()
        );
    }
    // RFC 7606 section 3: the most severe receiver action across all findings.
    let overall_action = update.attributes.aggregate_validation_action();
    println!("Most severe receiver action: {overall_action}");

    // --- Round-trip: encode the parsed message back to wire bytes --------
    let reencoded = parsed.encode(AsnLength::Bits32)?;
    println!(
        "\nRound-trip: {} wire bytes -> parsed -> {} re-encoded bytes (byte-identical: {})",
        wire.len(),
        reencoded.len(),
        wire == reencoded
    );

    Ok(())
}
