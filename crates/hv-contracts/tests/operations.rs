//! `hypervibe.operations-readings/1` against its recorded pages.
//!
//! Two pages decode and encode back to the same value: the glance's twelve
//! items all `not_served`, and one mixed page with every kind of this
//! version, absent cells, a scope, an owner's word and a stale age. Three
//! pages are refused: an absent code outside the nine, a reading with both
//! a value and `absent`, and one reading over the list's bound. Inline cases
//! refuse what the form keeps closed: unknown members, free JSON as a value,
//! fractions, another schema id.

use std::fs;
use std::path::PathBuf;

use hv_contracts::operations::{
    AbsentCode, Cell, MAX_READINGS, Outcome, ReadingsDocument, SCHEMA, Value,
};
use serde_json::{Value as Json, json};

fn page(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/operations")
        .join(name);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn decode(text: &str) -> Result<ReadingsDocument, serde_json::Error> {
    serde_json::from_str(text)
}

/// Decodes the page and checks that encoding gives the page's value back.
fn round_trip(name: &str) -> ReadingsDocument {
    let text = page(name);
    let document = decode(&text).unwrap_or_else(|e| panic!("{name} decodes: {e}"));
    let encoded = serde_json::to_value(&document).expect("encodes");
    let recorded: Json = serde_json::from_str(&text).expect("the page is JSON");
    assert_eq!(encoded, recorded, "{name}: encoding gives the page back");
    document
}

#[test]
fn every_glance_item_not_served_decodes_and_encodes_back() {
    let document = round_trip("all-not-served.json");
    assert_eq!(document.readings.len(), 12);
    for reading in document.readings.iter() {
        assert_eq!(
            reading.outcome,
            Outcome::Absent(hv_contracts::operations::Absent {
                code: AbsentCode::NotServed,
                word: None,
            }),
            "{}",
            reading.id.as_str()
        );
    }
}

#[test]
fn a_mixed_page_decodes_each_kind_and_encodes_back() {
    let document = round_trip("mixed.json");
    let readings = document.readings.as_slice();
    let Outcome::Value(Value::Table(pools)) = &readings[0].outcome else {
        panic!("the pools are a table");
    };
    assert!(pools.more);
    assert_eq!(
        pools.rows[1][1],
        Cell::Absent(hv_contracts::operations::CellAbsent {
            absent: AbsentCode::NotMeasured,
        })
    );
    assert_eq!(readings[2].outcome, Outcome::Value(Value::Figure(12)));
    assert_eq!(
        readings[2]
            .scope
            .as_ref()
            .and_then(|s| s.node.as_ref())
            .map(|n| n.as_str()),
        Some("workstation")
    );
    let Outcome::Value(Value::State(level)) = &readings[3].outcome else {
        panic!("the level is a state");
    };
    assert_eq!(level.key.as_str(), "busy");
    assert_eq!(level.since_ms, Some(1_794_999_990_000));
    assert_eq!(readings[3].stale_age_ms, Some(61_000));
}

#[test]
fn an_absent_code_outside_the_nine_is_refused() {
    assert!(decode(&page("refused-unknown-code.json")).is_err());
}

#[test]
fn a_reading_with_both_a_value_and_absent_is_refused() {
    assert!(decode(&page("refused-both-members.json")).is_err());
}

#[test]
fn a_list_over_its_bound_is_refused() {
    let text = page("refused-too-many.json");
    let recorded: Json = serde_json::from_str(&text).expect("the page is JSON");
    assert_eq!(
        recorded["readings"].as_array().map(Vec::len),
        Some(MAX_READINGS + 1),
        "the page is one reading over the bound"
    );
    assert!(decode(&text).is_err());
}

#[test]
fn what_the_form_keeps_closed_is_refused() {
    let base =
        |reading: Json| json!({"schema": SCHEMA, "read_at_unix_ms": 1, "readings": [reading]});
    let refused = [
        ("neither member", base(json!({"id": "a/b"}))),
        (
            "free JSON as a value",
            base(json!({"id": "a/b", "value": [1, 2]})),
        ),
        (
            "a fraction as a figure",
            base(json!({"id": "a/b", "value": 1.5})),
        ),
        (
            "a member added to a reading",
            base(json!({"id": "a/b", "value": 1, "unit": "count"})),
        ),
        (
            "a member added to a state",
            base(json!({"id": "a/b", "value": {"key": "ok", "since": 1}})),
        ),
        (
            "a member added to absent",
            base(json!({"id": "a/b", "absent": {"code": "no_source", "why": "x"}})),
        ),
        (
            "an empty word",
            base(json!({"id": "a/b", "absent": {"code": "no_source", "word": ""}})),
        ),
        (
            "an id over its bound",
            base(json!({"id": "a".repeat(129), "value": 1})),
        ),
        (
            "a state with no key",
            base(json!({"id": "a/b", "value": {"reason": "x"}})),
        ),
        (
            "a cell of free JSON",
            base(json!({"id": "a/b", "value": {"rows": [[{"n": 1}]]}})),
        ),
        (
            "another schema id",
            json!({"schema": "hypervibe.operations-readings/2", "read_at_unix_ms": 1, "readings": []}),
        ),
        (
            "a member added to the document",
            json!({"schema": SCHEMA, "read_at_unix_ms": 1, "readings": [], "x": 1}),
        ),
        ("no schema", json!({"read_at_unix_ms": 1, "readings": []})),
    ];
    // The detector reads a sound document first.
    assert!(
        serde_json::from_value::<ReadingsDocument>(base(json!({"id": "a/b", "value": 1}))).is_ok()
    );
    for (name, value) in refused {
        assert!(
            serde_json::from_value::<ReadingsDocument>(value).is_err(),
            "{name} must be refused"
        );
    }
}

#[test]
fn the_document_is_written_with_its_schema_id_first() {
    let document = round_trip("all-not-served.json");
    let text = serde_json::to_string(&document).expect("encodes");
    assert!(
        text.starts_with(&format!("{{\"schema\":\"{SCHEMA}\"")),
        "{text}"
    );
}
