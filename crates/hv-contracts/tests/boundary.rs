//! The product boundary of `rocket.app/1` (hypervibe PR #50; Rocket!
//! interface spec, part A, section 0.1 items 4 and 5).
//!
//! Rocket! has no sidebar, lane picker, inbox, pool or economics surface:
//! the workspace directory, cross-lane attention and Operations live only in
//! Lanes, and no money or subscription economics cross the protocol. This
//! test walks every exported document and fails on a member name, an enum
//! value or a constant tag whose words include one of [`FORBIDDEN`]. Words
//! are the parts of a name split at `_`, `-`, `/` and `.`. A sabotage case
//! proves the detector catches a planted schema.
//!
//! `pool` is not forbidden: a model reference names a Throttle pool by
//! design (PRD RKT-RT-6), and that names a route, not a pool surface.
#![cfg(feature = "conv-rocket-app")]

use hv_contracts::conversation::rocket_app::schema;
use serde_json::{Value, json};

/// Words that never name a member or a value of the protocol.
const FORBIDDEN: &[&str] = &[
    "lane",
    "lanes",
    "board",
    "fleet",
    "sidebar",
    "layout",
    "pane",
    "headroom",
    "overflow",
    "usd",
    "price",
    "capacity",
    "economics",
    "paid",
];

/// The forbidden words of `name`.
fn forbidden_words(name: &str) -> Vec<&'static str> {
    name.split(['_', '-', '/', '.'])
        .filter_map(|word| {
            FORBIDDEN
                .iter()
                .copied()
                .find(|forbidden| word.eq_ignore_ascii_case(forbidden))
        })
        .collect()
}

/// Every hit in `schema`, with its path.
fn hits(schema: &Value, path: &str, out: &mut Vec<String>) {
    match schema {
        Value::Object(map) => {
            if let Some(Value::Object(properties)) = map.get("properties") {
                for (name, sub) in properties {
                    for word in forbidden_words(name) {
                        out.push(format!("{path}: member {name} names {word}"));
                    }
                    hits(sub, &format!("{path}/properties/{name}"), out);
                }
            }
            if let Some(Value::Array(values)) = map.get("enum") {
                for value in values.iter().filter_map(Value::as_str) {
                    for word in forbidden_words(value) {
                        out.push(format!("{path}: value {value} names {word}"));
                    }
                }
            }
            if let Some(value) = map.get("const").and_then(Value::as_str) {
                for word in forbidden_words(value) {
                    out.push(format!("{path}: constant {value} names {word}"));
                }
            }
            if let Some(items) = map.get("items") {
                hits(items, &format!("{path}/items"), out);
            }
            if let Some(Value::Array(options)) = map.get("oneOf") {
                for (index, option) in options.iter().enumerate() {
                    hits(option, &format!("{path}/oneOf/{index}"), out);
                }
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                hits(item, &format!("{path}/{index}"), out);
            }
        }
        _ => {}
    }
}

#[test]
fn no_document_names_a_lanes_surface_or_economics() {
    let mut found = Vec::new();
    let mut documents = 0;
    for (name, document) in schema::documents() {
        hits(&document, &name, &mut found);
        documents += 1;
    }
    assert!(documents >= 14, "only {documents} documents");
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn the_detector_catches_a_planted_schema() {
    let planted = json!({
        "type": "object",
        "properties": {
            "pool_headroom": { "type": "integer" },
            "view": { "type": "string", "enum": ["transcript", "sidebar"] },
            "body": {
                "oneOf": [{ "const": "lane/attach" }],
                "items": { "properties": { "usd_micros": { "type": "integer" } } }
            },
            "pool": { "type": "string" },
            "planet": { "type": "string" }
        }
    });
    let mut found = Vec::new();
    hits(&planted, "planted", &mut found);
    found.sort();
    let mut expected = [
        "planted/properties/body/items: member usd_micros names usd",
        "planted/properties/body/oneOf/0: constant lane/attach names lane",
        "planted: member pool_headroom names headroom",
        "planted/properties/view: value sidebar names sidebar",
    ];
    expected.sort_unstable();
    assert_eq!(found, expected);
}
