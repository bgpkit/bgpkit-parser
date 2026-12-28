//! Cross-path parity and golden snapshot over the MRT fixture corpus.
//!
//! The crate has several element-producing paths: the owned `Elementor` projection, the
//! borrowed `next_record_elems` view, the default `into_elem_iter` (borrowed RIB view + owned
//! updates), the fallible iterators and the lightweight `into_route_iter`. This test runs every
//! MRT fixture through each of them, asserts they agree, and pins a summary digest per file so
//! an unintended output change in a refactor is visible.
//!
//! Run with `UPDATE_GOLDEN=1 cargo test --test decoder_corpus` to rewrite
//! `tests/fixtures/decoder_golden.tsv` after an intentional behaviour change.

use bgpkit_parser::models::*;
use bgpkit_parser::{BgpkitParser, DiagnosticEvent, Elementor};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

fn corpus_files() -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("read fixture dir") {
            let path = entry.expect("fixture entry").path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("gz") {
                out.push(path);
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut files = Vec::new();
    walk(&root, &mut files);
    files.sort();
    files
}

fn rel(path: &Path) -> String {
    path.strip_prefix(Path::new(env!("CARGO_MANIFEST_DIR")))
        .unwrap_or(path)
        .display()
        .to_string()
        .replace('\\', "/")
}

fn owned_elems(path: &Path) -> Vec<BgpElem> {
    BgpkitParser::new(path.to_str().unwrap())
        .unwrap()
        .into_elem_iter()
        .collect()
}

fn elementor_elems(path: &Path) -> Vec<BgpElem> {
    let mut elementor = Elementor::default();
    let mut elems = Vec::new();
    for record in BgpkitParser::new(path.to_str().unwrap())
        .unwrap()
        .into_record_iter()
    {
        if let MrtMessage::TableDumpV2Message(TableDumpV2Message::PeerIndexTable(_)) =
            &record.message
        {
            elementor.set_peer_table(record).expect("peer table record");
            continue;
        }
        elems.extend(elementor.record_to_elems(record));
    }
    elems
}

fn borrowed_elems(path: &Path) -> Vec<BgpElem> {
    let mut parser = BgpkitParser::new(path.to_str().unwrap()).unwrap();
    let mut elems = Vec::new();
    while let Some(batch) = parser.next_record_elems() {
        elems.extend(batch.iter().map(|elem| elem.to_bgp_elem()));
    }
    elems
}

fn route_projection(elem: &BgpElem) -> BgpRouteElem {
    BgpRouteElem {
        timestamp: elem.timestamp,
        elem_type: elem.elem_type,
        peer_ip: elem.peer_ip,
        peer_asn: elem.peer_asn,
        prefix: elem.prefix,
        as_path: elem.as_path.clone().map(std::sync::Arc::new),
    }
}

/// Whether `needle` appears in `haystack` in order (not necessarily contiguously).
fn is_subsequence<T: PartialEq>(needle: &[T], haystack: &[T]) -> bool {
    let mut it = haystack.iter();
    needle.iter().all(|n| it.any(|h| h == n))
}

fn golden_line(path: &Path) -> String {
    let name = rel(path);
    let owned = owned_elems(path);

    // The owned Elementor path, the default iterator, the fallible iterator and the route
    // iterator projection must all agree element for element.
    let elementor = elementor_elems(path);
    assert_eq!(
        elementor, owned,
        "{name}: Elementor disagrees with into_elem_iter"
    );
    let fallible: Vec<BgpElem> = BgpkitParser::new(path.to_str().unwrap())
        .unwrap()
        .into_fallible_elem_iter()
        .filter_map(Result::ok)
        .collect();
    assert_eq!(
        fallible, owned,
        "{name}: fallible elem iterator disagrees with into_elem_iter"
    );
    let routes: Vec<BgpRouteElem> = BgpkitParser::new(path.to_str().unwrap())
        .unwrap()
        .into_route_iter()
        .collect();
    let projected: Vec<BgpRouteElem> = owned.iter().map(route_projection).collect();
    assert_eq!(
        routes, projected,
        "{name}: route iterator disagrees with the elem projection"
    );

    // The borrowed view serves only TABLE_DUMP_V2 RIB and BGP4MP_AS4 update records; on a
    // fully-served file it must return exactly the owned elements, and on a mixed file the
    // elements it does serve must be an ordered subsequence of the owned stream.
    let borrowed = borrowed_elems(path);
    assert!(
        borrowed.len() <= owned.len(),
        "{name}: borrowed path yielded more elements than owned"
    );
    if borrowed.len() == owned.len() {
        assert_eq!(
            borrowed, owned,
            "{name}: borrowed view disagrees with into_elem_iter"
        );
    } else {
        assert!(
            is_subsequence(&borrowed, &owned),
            "{name}: borrowed elements are not an ordered subsequence of the owned elements"
        );
    }
    let counted = BgpkitParser::new(path.to_str().unwrap())
        .unwrap()
        .count_elems()
        .expect("count without filters");
    assert_eq!(
        counted,
        owned.len(),
        "{name}: count_elems disagrees with into_elem_iter"
    );

    // Validation findings are part of the observable output; pin their count and order.
    let mut warnings = 0usize;
    let mut warning_text = String::new();
    for event in BgpkitParser::new(path.to_str().unwrap())
        .unwrap()
        .into_diagnostic_iter()
    {
        if let DiagnosticEvent::Record {
            warnings: found, ..
        } = event
        {
            warnings += found.len();
            for warning in found {
                writeln!(warning_text, "{}", warning.code()).unwrap();
            }
        }
    }

    let announces = owned
        .iter()
        .filter(|e| e.elem_type == ElemType::ANNOUNCE)
        .count();
    let withdraws = owned.len() - announces;
    let mut psv = String::new();
    for elem in &owned {
        psv.push_str(&elem.to_psv());
        psv.push('\n');
    }
    let psv_md5 = format!("{:x}", md5::compute(psv.as_bytes()));
    let warn_md5 = format!("{:x}", md5::compute(warning_text.as_bytes()));
    format!(
        "{name}\t{}\t{announces}\t{withdraws}\t{}\t{warnings}\t{psv_md5}\t{warn_md5}",
        owned.len(),
        routes.len()
    )
}

#[test]
fn corpus_decoder_paths_agree_and_match_golden() {
    let golden_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/decoder_golden.tsv");
    let mut actual =
        String::from("# fixture\telems\tannounce\twithdraw\troutes\twarnings\tpsv_md5\twarn_md5\n");
    for path in corpus_files() {
        let line = golden_line(&path);
        writeln!(actual, "{line}").unwrap();
    }

    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&golden_path, &actual).expect("write golden snapshot");
        return;
    }
    let expected = std::fs::read_to_string(&golden_path).expect("read golden snapshot");
    assert_eq!(
        actual, expected,
        "decoder corpus output differs from tests/fixtures/decoder_golden.tsv; \
         rerun with UPDATE_GOLDEN=1 after an intentional change"
    );
}
