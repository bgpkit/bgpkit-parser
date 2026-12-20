//! # RFC 7606 Treat-as-Withdrawal and Receiver Error Classification
//!
//! This example demonstrates how to detect malformed BGP UPDATE messages and
//! classify them using bgpkit-parser's [`BgpValidationWarning::action`] and
//! [`BgpValidationWarning::code`] APIs, applying the "most severe wins" rule
//! across all findings in an UPDATE.
//!
//! ## Receiver actions (RFC 7606 / RFC 7607 / RFC 9774)
//!
//! 1. **Session reset** (`ValidationAction::SessionReset`): fatal NOTIFICATION.
//!    Triggered by syntactically incorrect classic NLRI, malformed attribute
//!    lists, or duplicate MP_REACH_NLRI/MP_UNREACH_NLRI attributes.
//!
//! 2. **AFI/SAFI disable** (`ValidationAction::AfiSafiDisable`): disable the
//!    affected address family (or reset the session if unsupported). Triggered
//!    by malformed MP_REACH_NLRI or MP_UNREACH_NLRI attributes.
//!
//! 3. **Treat-as-withdraw** (`ValidationAction::TreatAsWithdraw`): withdraw all
//!    routes in the UPDATE. Triggered by malformed well-known mandatory
//!    attributes, unrecognized well-known attributes, AS 0 in AS_PATH, AS_SET
//!    or AS_CONFED_SET segments, and communities/MED/LOCAL_PREF errors.
//!
//! 4. **Attribute discard** (`ValidationAction::AttributeDiscard`): drop the
//!    malformed attribute and retain the route. Triggered by malformed optional
//!    transitive attributes such as AGGREGATOR, AS4_PATH, AS4_AGGREGATOR, and
//!    non-MP duplicate attributes.
//!
//! 5. **None** (`ValidationAction::None`): sender-side conformance findings
//!    (such as reserved flag bits, non-zero trailing prefix bits, MP attributes
//!    not placed first, or multiple NLRI carriers) that imply no receiver
//!    action and are excluded from the action counters above.
//!
//! Run with:
//! ```sh
//! cargo run --example treat_as_withdrawal --features="local"
//! ```

use bgpkit_parser::error::{BgpValidationWarning, ValidationAction};
use bgpkit_parser::models::{Bgp4MpEnum, BgpMessage, MrtMessage};
use bgpkit_parser::BgpkitParser;

fn action_label(action: ValidationAction) -> &'static str {
    match action {
        ValidationAction::SessionReset => "NOTIFICATION (session reset)",
        ValidationAction::AfiSafiDisable => "AFI/SAFI DISABLE",
        ValidationAction::TreatAsWithdraw => "TREAT-AS-WITHDRAWAL",
        ValidationAction::AttributeDiscard => "ATTRIBUTE DISCARD",
        ValidationAction::None => "NONE (sender-side finding)",
    }
}

fn action_description(action: ValidationAction) -> &'static str {
    match action {
        ValidationAction::SessionReset => "session reset",
        ValidationAction::AfiSafiDisable => "AFI/SAFI disabled",
        ValidationAction::TreatAsWithdraw => "routes withdrawn",
        ValidationAction::AttributeDiscard => "attribute discarded",
        ValidationAction::None => "no receiver action",
    }
}

fn main() {
    let url = "https://data.ris.ripe.net/rrc00/2026.07/updates.20260727.0000.gz";

    println!("Scanning {} for BGP error-handling issues...\n", url);

    let parser = match BgpkitParser::new(url) {
        Ok(p) => p.disable_warnings(),
        Err(e) => {
            eprintln!("Failed to create parser: {}", e);
            return;
        }
    };

    let mut total_records = 0u64;
    let mut records_with_issues = 0u64;
    let mut session_reset = 0u64;
    let mut afi_safi_disable = 0u64;
    let mut treat_as_withdraw = 0u64;
    let mut attribute_discard = 0u64;
    let mut sender_side_only = 0u64;

    for result in parser.into_fallible_record_iter() {
        match result {
            Ok(record) => {
                total_records += 1;

                let warnings = extract_validation_warnings(&record);
                if warnings.is_empty() {
                    continue;
                }
                records_with_issues += 1;

                // Most severe action for this record (ValidationAction is ordered
                // from SessionReset down to None).
                let overall_action = warnings
                    .iter()
                    .map(BgpValidationWarning::action)
                    .min()
                    .unwrap_or(ValidationAction::None);

                match overall_action {
                    ValidationAction::SessionReset => session_reset += 1,
                    ValidationAction::AfiSafiDisable => afi_safi_disable += 1,
                    ValidationAction::TreatAsWithdraw => treat_as_withdraw += 1,
                    ValidationAction::AttributeDiscard => attribute_discard += 1,
                    ValidationAction::None => {
                        sender_side_only += 1;
                        continue;
                    }
                }

                println!(
                    "--- {} (record #{}) ---",
                    action_label(overall_action),
                    total_records
                );

                for warning in warnings {
                    let action = warning.action();
                    let marker = if action == overall_action { "→" } else { " " };
                    println!("  {marker} [{}] {warning}", warning.code());
                    println!("    action: {}", action_description(action));

                    if let BgpValidationWarning::MalformedNlri { raw_bytes, .. } = warning {
                        let display_len = raw_bytes.len().min(32);
                        println!(
                            "    raw NLRI ({} bytes): {:02x?}",
                            display_len,
                            &raw_bytes[..display_len]
                        );
                    }
                }
                println!();
            }
            Err(e) => {
                total_records += 1;
                session_reset += 1;
                if let Some(bytes) = &e.bytes {
                    eprintln!(
                        "Record #{}: FATAL ({} raw bytes preserved): {}",
                        total_records,
                        bytes.len(),
                        e
                    );
                } else {
                    eprintln!("Record #{}: FATAL: {}", total_records, e);
                }
            }
        }
    }

    println!("=== Summary ===");
    println!("Total records scanned: {}", total_records);
    println!("Records with issues: {}", records_with_issues);
    println!("  Session reset:        {}", session_reset);
    println!("  AFI/SAFI disable:     {}", afi_safi_disable);
    println!("  Treat-as-withdrawal:  {}", treat_as_withdraw);
    println!("  Attribute discard:    {}", attribute_discard);
    println!("  Sender-side only:     {}", sender_side_only);
}

/// Extract validation warnings from an MrtRecord.
fn extract_validation_warnings(
    record: &bgpkit_parser::models::MrtRecord,
) -> &[BgpValidationWarning] {
    let bgp_message = match &record.message {
        MrtMessage::Bgp4Mp(Bgp4MpEnum::Message(msg)) => &msg.bgp_message,
        _ => return &[],
    };

    match bgp_message {
        BgpMessage::Update(u) => u.attributes.validation_warnings(),
        _ => &[],
    }
}
