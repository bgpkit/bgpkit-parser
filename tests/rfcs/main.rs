//! Per-RFC wire-level conformance tests.
//!
//! Cargo does not treat `.rs` files under `tests/rfcs/` as separate test targets, so
//! every per-RFC module is declared here and the whole RFC suite runs as one
//! `rfcs` target: `cargo test --test rfcs -- rfc7607` filters to one RFC.
//!
//! Each `rfcXXXX.rs` module builds minimal wire bytes with `common` helpers, feeds
//! them to the public parser entry points, and asserts the parsed values and the
//! emitted `BgpValidationWarning` codes/actions. Test names carry the clause id
//! so the clause ledger and the tests join by id; the `validation_rules()`
//! metadata carries `(rfc, section)` references (not clause ids) and joins the
//! ledger by RFC number and section.

mod common;
mod rfc10005;
mod rfc10085;
mod rfc10093;
mod rfc2545;
mod rfc2918;
mod rfc4271;
mod rfc4271bis;
mod rfc4486;
mod rfc4724;
mod rfc5291;
mod rfc5292;
mod rfc5492;
mod rfc6286;
mod rfc6396;
mod rfc6397;
mod rfc6608;
mod rfc6793;
mod rfc7311;
mod rfc7313;
mod rfc7607;
mod rfc7854;
mod rfc8050;
mod rfc8092;
mod rfc8205;
mod rfc8538;
mod rfc8669;
mod rfc8955;
mod rfc8956;
mod rfc9003;
mod rfc9012;
mod rfc9069;
mod rfc9072;
mod rfc9252;
mod rfc9384;
mod rfc9494;
mod rfc9736;
mod rfc9793;
mod rfc9832;
mod rfc9972;
