//! Input ownership, inbox dispositions and the other contract enums of the
//! protocol are the settings registry's contract values, verbatim (PRD
//! RKT-RT-2, RKT-RT-14, RKT-CE-8, RKT-TL-2).
//!
//! The registry words are read from `tests/fixtures/settings-registry.contract.json`,
//! a checked-in copy of the contract values at bw-tools `3f5742997d`, so a
//! registry change is a deliberate fixture change. Each check is a function
//! that a sabotage case feeds a planted registry.
#![cfg(feature = "conv-rocket-app")]

use std::fs;
use std::path::Path;

use hv_contracts::conversation::rocket_app::*;
use serde_json::Value;

fn registry() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/settings-registry.contract.json");
    let text = fs::read_to_string(&path).expect("read the registry fixture");
    serde_json::from_str(&text).expect("the registry fixture is JSON")
}

/// The string list at `field` of the contract value `key`.
fn words(registry: &Value, key: &str, field: &str) -> Vec<String> {
    registry["values"][key][field]
        .as_array()
        .unwrap_or_else(|| panic!("{key}.{field} is a list"))
        .iter()
        .map(|word| word.as_str().expect("a word").to_owned())
        .collect()
}

fn wires<E: WireEnum>() -> Vec<String> {
    E::ALL
        .iter()
        .map(|variant| variant.wire().to_owned())
        .collect()
}

/// Every way the disposition enum disagrees with `registry`.
fn disposition_problems(registry: &Value) -> Vec<String> {
    let mut problems = Vec::new();
    let values = words(registry, "inbox.disposition", "values");
    let intermediate = words(registry, "inbox.disposition", "intermediate");
    let terminal = words(registry, "inbox.disposition", "terminal");
    if wires::<InboxDisposition>() != values {
        problems.push("inbox.disposition values differ".to_owned());
    }
    for disposition in InboxDisposition::ALL {
        let word = disposition.wire().to_owned();
        let (inner, last) = (intermediate.contains(&word), terminal.contains(&word));
        if inner == last {
            problems.push(format!("{word} is not intermediate xor terminal"));
        }
        if disposition.is_terminal() != last {
            problems.push(format!("{word}: is_terminal disagrees with the registry"));
        }
    }
    if wires::<CancelReason>() != words(registry, "inbox.disposition", "cancel_reasons") {
        problems.push("inbox.disposition cancel_reasons differ".to_owned());
    }
    problems
}

/// Every way the ownership enums disagree with `registry`.
fn ownership_problems(registry: &Value) -> Vec<String> {
    let mut problems = Vec::new();
    if wires::<InputOwnership>() != words(registry, "input.ownership", "values") {
        problems.push("input.ownership values differ".to_owned());
    }
    let transitions = words(registry, "input.ownership", "transitions");
    for transition in OwnershipTransition::ALL {
        if !transitions.contains(&transition.wire().to_owned()) {
            problems.push(format!("transition {transition} is not in the registry"));
        }
    }
    if wires::<OwnershipTransition>().len() != transitions.len() {
        problems.push("input.ownership transitions differ in number".to_owned());
    }
    problems
}

#[test]
fn every_disposition_is_intermediate_xor_terminal_as_the_registry_says() {
    let registry = registry();
    assert_eq!(disposition_problems(&registry), Vec::<String>::new());
    let terminal: Vec<InboxDisposition> = InboxDisposition::ALL
        .iter()
        .copied()
        .filter(|disposition| disposition.is_terminal())
        .collect();
    assert_eq!(
        terminal,
        [
            InboxDisposition::Absorbed,
            InboxDisposition::Delivered,
            InboxDisposition::Cancelled
        ]
    );
}

#[test]
fn ownership_words_and_transitions_are_the_registry_values() {
    assert_eq!(ownership_problems(&registry()), Vec::<String>::new());
}

#[test]
fn owner_state_attempt_owner_mcp_outcome_class_and_artifact_state_are_the_registry_values() {
    let registry = registry();
    assert_eq!(
        wires::<BackgroundOwnerState>(),
        words(&registry, "background.owner_state", "values")
    );
    let mut owners = words(&registry, "attempt.owner", "values");
    owners.push(
        registry["values"]["attempt.owner"]["missing"]
            .as_str()
            .expect("the missing word")
            .to_owned(),
    );
    assert_eq!(wires::<AttemptOwner>(), owners);
    assert_eq!(
        wires::<McpCallOutcome>(),
        words(&registry, "mcp.call_outcome", "values")
    );
    assert_eq!(
        wires::<RequestClass>(),
        words(&registry, "request_class", "values")
    );
    assert_eq!(
        wires::<ConsequenceClass>(),
        words(&registry, "consequence_class", "values")
    );
    assert_eq!(
        wires::<ArtifactState>(),
        words(&registry, "artifact.state", "values")
    );
    assert_eq!(
        wires::<DiscoveryEmptyReason>(),
        words(&registry, "mcp.discovery_empty_reason", "values")
    );
}

/// The detectors catch a planted registry: a terminal word moved to the
/// intermediate list, a cancel reason renamed, and a transition dropped.
#[test]
fn the_detectors_catch_a_planted_registry() {
    let mut planted = registry();
    let disposition = &mut planted["values"]["inbox.disposition"];
    disposition["terminal"] = serde_json::json!(["absorbed", "delivered"]);
    disposition["intermediate"] = serde_json::json!(["queued", "taken", "requeued", "cancelled"]);
    disposition["cancel_reasons"] = serde_json::json!(["user", "expired", "revoked", "gone"]);
    planted["values"]["input.ownership"]["transitions"] =
        serde_json::json!(["acquire", "transfer", "expire", "revoke", "close"]);
    let problems = disposition_problems(&planted);
    assert!(
        problems.contains(&"cancelled: is_terminal disagrees with the registry".to_owned()),
        "{problems:?}"
    );
    assert!(
        problems.contains(&"inbox.disposition cancel_reasons differ".to_owned()),
        "{problems:?}"
    );
    let problems = ownership_problems(&planted);
    assert!(
        problems.contains(&"transition drain is not in the registry".to_owned()),
        "{problems:?}"
    );
}
