//! A BGP header whose length disagrees with the bytes present must be reported.
//!
//! RFC 4271 §4.3 derives the NLRI length from the header length, so a message cut short loses its
//! last prefixes. The parser reads what is there, and the only trace of the loss is this warning,
//! which used to compare the already clamped length and so could not fire for a truncated message.

use bgpkit_parser::models::*;
use bgpkit_parser::parser::bgp::parse_bgp_message;
use bgpkit_parser::BgpkitParser;
use bytes::Bytes;
use log::{Level, LevelFilter, Log, Metadata, Record};
use std::io::Cursor;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Mutex;

const MISMATCH: &str = "does not match the actual length";

static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
static TEST_LOGGER: TestLogger = TestLogger;

struct TestLogger;

impl Log for TestLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= Level::Warn
    }

    fn log(&self, record: &Record) {
        if self.enabled(record.metadata()) {
            WARNINGS.lock().unwrap().push(record.args().to_string());
        }
    }

    fn flush(&self) {}
}

/// The length-mismatch warnings logged since the last call.
fn take_mismatches() -> Vec<String> {
    std::mem::take(&mut *WARNINGS.lock().unwrap())
        .into_iter()
        .filter(|warning| warning.contains(MISMATCH))
        .collect()
}

fn prefix(text: &str) -> NetworkPrefix {
    NetworkPrefix::from_str(text).unwrap()
}

fn update() -> BgpUpdateMessage {
    let mut attributes = Attributes::default();
    attributes.add_attr(AttributeValue::Origin(Origin::IGP).into());
    attributes.add_attr(AttributeValue::AsPath(AsPath::from_sequence([64500, 64501])).into());
    attributes.add_attr(AttributeValue::NextHop(IpAddr::from_str("192.0.2.254").unwrap()).into());
    BgpUpdateMessage {
        withdrawn_prefixes: vec![],
        attributes,
        announced_prefixes: vec![prefix("203.0.113.0/24"), prefix("198.51.100.0/24")],
    }
}

/// The message with its last prefix (four octets) cut off and the header length left alone.
fn truncated(mut wire: Vec<u8>) -> Vec<u8> {
    wire.truncate(wire.len() - 4);
    wire
}

fn announced(wire: Vec<u8>) -> Vec<NetworkPrefix> {
    match parse_bgp_message(&mut Bytes::from(wire), false, &AsnLength::Bits32).unwrap() {
        BgpMessage::Update(update) => update.announced_prefixes,
        other => panic!("expected an UPDATE, got {other:?}"),
    }
}

fn bgp4mp_record(wire_update: BgpUpdateMessage) -> MrtRecord {
    MrtRecord {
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
            peer_ip: IpAddr::from_str("192.0.2.1").unwrap(),
            local_ip: IpAddr::from_str("192.0.2.2").unwrap(),
            bgp_message: BgpMessage::Update(wire_update),
        })),
    }
}

/// An MRT record whose BGP message is cut short by four octets, with the MRT length made to match
/// so only the BGP header overstates what follows.
fn truncated_record() -> Vec<u8> {
    let mut wire = bgp4mp_record(update()).encode().unwrap().to_vec();
    wire.truncate(wire.len() - 4);
    let body_len = (wire.len() - 12) as u32;
    wire[8..12].copy_from_slice(&body_len.to_be_bytes());
    wire
}

// One test: the logger is process-wide, so the cases share it and run in order.
#[test]
fn length_mismatch_is_logged_against_the_declared_length() {
    log::set_logger(&TEST_LOGGER).unwrap();
    log::set_max_level(LevelFilter::Warn);

    let wire = BgpMessage::Update(update())
        .encode(AsnLength::Bits32)
        .unwrap()
        .to_vec();
    let declared_body = wire.len() - 19;

    // A message as long as its header says is silent.
    assert_eq!(announced(wire.clone()).len(), 2);
    assert_eq!(take_mismatches(), Vec::<String>::new());

    // Cut short: still parsed as far as it goes, and now reported with the declared length.
    assert_eq!(
        announced(truncated(wire.clone())),
        vec![prefix("203.0.113.0/24")]
    );
    assert_eq!(
        take_mismatches(),
        vec![format!(
            "BGP message length {declared_body} does not match the actual length {} (parsing BGP message)",
            declared_body - 4
        )]
    );

    // Octets after the declared length were reported before and still are.
    let mut trailing = wire.clone();
    trailing.extend_from_slice(&[0, 0]);
    assert_eq!(announced(trailing).len(), 2);
    assert_eq!(take_mismatches().len(), 1);

    // The element and route iterators frame the message themselves and report it too.
    let elems = BgpkitParser::from_reader(Cursor::new(truncated_record()))
        .into_elem_iter()
        .count();
    assert_eq!(elems, 1);
    assert_eq!(take_mismatches().len(), 1, "element iterator");

    let routes = BgpkitParser::from_reader(Cursor::new(truncated_record()))
        .into_route_iter()
        .count();
    assert_eq!(routes, 1);
    assert_eq!(take_mismatches().len(), 1, "route iterator");

    // The borrowed element view frames the message itself instead of going through
    // `bgp_body_length`, so it clamps the same declared length. It used to do that in silence and
    // return the prefixes it could reach, which is the loss this warning exists to make visible.
    let mut view = BgpkitParser::from_reader(Cursor::new(truncated_record()));
    let mut view_prefixes: Vec<String> = Vec::new();
    while let Some(record) = view.next_record_elems() {
        view_prefixes.extend(record.iter().map(|elem| elem.prefix().to_string()));
    }
    assert_eq!(view_prefixes, vec!["203.0.113.0/24".to_string()]);
    assert_eq!(
        take_mismatches(),
        vec![format!(
            "BGP message length {declared_body} does not match the actual length {} (parsing BGP message)",
            declared_body - 4
        )],
        "record element view reports the same numbers as the owned path"
    );

    // `count_elems` runs the same walk, so it reports the same record the same way.
    let counted = BgpkitParser::from_reader(Cursor::new(truncated_record())).count_elems();
    assert_eq!(counted, Some(1));
    assert_eq!(
        take_mismatches(),
        vec![format!(
            "BGP message length {declared_body} does not match the actual length {} (parsing BGP message)",
            declared_body - 4
        )],
        "count_elems reports the same numbers"
    );

    // The declared length can also fall short of the octets present. Both directions are the same
    // loss on this path: the walk keeps the pair and `bgp_body_length` reports either.
    let mut trailing = bgp4mp_record(update()).encode().unwrap().to_vec();
    trailing.extend_from_slice(&[0, 0]);
    let body_len = (trailing.len() - 12) as u32;
    trailing[8..12].copy_from_slice(&body_len.to_be_bytes());
    let mut trailing_view = BgpkitParser::from_reader(Cursor::new(trailing));
    let mut trailing_prefixes = 0usize;
    while let Some(record) = trailing_view.next_record_elems() {
        trailing_prefixes += record.len();
    }
    assert_eq!(trailing_prefixes, 2);
    assert_eq!(take_mismatches().len(), 1, "trailing octets in the view");

    // A record the walk cannot finish is not served at all, so the report has to come from the
    // owned parser it falls back to. Logging inside the walk would report this one twice.
    let mut abandoned = bgp4mp_record(update()).encode().unwrap().to_vec();
    abandoned.truncate(abandoned.len() - 12);
    let body_len = (abandoned.len() - 12) as u32;
    abandoned[8..12].copy_from_slice(&body_len.to_be_bytes());
    let mut abandoned_view = BgpkitParser::from_reader(Cursor::new(abandoned));
    let mut abandoned_records = 0usize;
    while let Some(record) = abandoned_view.next_record_elems() {
        abandoned_records += record.len();
    }
    assert_eq!(abandoned_records, 0);
    assert_eq!(
        take_mismatches().len(),
        1,
        "abandoned record, reported once"
    );

    // A truncated record must not colour the next one: the pair describes one record and is taken
    // when that record is served.
    let mut stream = truncated_record();
    stream.extend_from_slice(bgp4mp_record(update()).encode().unwrap().as_ref());
    let mut stream_view = BgpkitParser::from_reader(Cursor::new(stream));
    let mut stream_prefixes = 0usize;
    while let Some(record) = stream_view.next_record_elems() {
        stream_prefixes += record.len();
    }
    assert_eq!(stream_prefixes, 3);
    assert_eq!(
        take_mismatches().len(),
        1,
        "only the truncated record is reported"
    );
}
