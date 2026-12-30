//! Per-RFC wire-level conformance tests.
//!
//! Cargo does not treat `.rs` files under `tests/rfcs/` as separate test targets, so
//! every per-RFC module is declared here and the whole RFC suite runs as one
//! `rfcs` target: `cargo test --test rfcs -- rfc7607` filters to one RFC.
//!
//! Each `rfcXXXX.rs` module builds minimal wire bytes with `common` helpers, feeds
//! them to the public parser entry points, and asserts the parsed values and the
//! emitted `BgpValidationWarning` codes/actions. Test names carry the clause id
//! (`rfc9012_3_1_4_egress_endpoint_ipv4`) so the clause ledger, the
//! `validation_rules()` metadata and the tests join by id.

mod common;
mod rfc10005;
mod rfc10093;
mod rfc4271;
mod rfc4271bis;
mod rfc4724;
mod rfc5492;
mod rfc6396;
mod rfc6793;
mod rfc7311;
mod rfc7313;
mod rfc7607;
mod rfc7854;
mod rfc8205;
mod rfc8669;
mod rfc8955;
mod rfc8956;
mod rfc9012;
mod rfc9252;
mod rfc9793;
