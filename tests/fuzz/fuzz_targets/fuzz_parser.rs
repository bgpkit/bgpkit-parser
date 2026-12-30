#![no_main]
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use bgpkit_parser::parser::mrt::mrt_record::parse_mrt_record;

fuzz_target!(|data: &[u8]| {
    let mut cursor = Cursor::new(data);
    // Drain the whole MRT stream so multi-record inputs reach every record decoder, not only
    // the first record.
    loop {
        let before = cursor.position();
        match parse_mrt_record(&mut cursor) {
            Ok(record) => {
                std::hint::black_box(record);
            }
            Err(_) => break,
        }
        if cursor.position() == before {
            break;
        }
    }
});
