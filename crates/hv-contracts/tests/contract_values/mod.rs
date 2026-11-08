//! The committed copy of the Rocket! contract values
//! (`tests/fixtures/rocket-contract-values.json`, a verbatim copy of the
//! settings registry's `contract.values` at bw-tools `3f5742997d`), and
//! small JSON helpers the drift tests share. The drift tests compare serde
//! names with these lists, so a renamed field or variant fails here (PRD
//! RKT-CF-4).
#![allow(dead_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use serde::Serialize;
use serde_json::Value;

/// The `values` member of the committed fixture.
pub fn values() -> Value {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rocket-contract-values.json");
    let text = fs::read_to_string(path).expect("read the contract-values fixture");
    let document: Value = serde_json::from_str(&text).expect("the fixture is JSON");
    assert_eq!(
        document["source"]["commit"], "3f5742997de2a2465ff3b44bdbb2b14b0b7a7d3b",
        "the fixture is pinned to the landed registry"
    );
    document["values"].clone()
}

/// The contract value `name`'s member `member` as a list of strings.
pub fn list(name: &str, member: &str) -> Vec<String> {
    strings(&values()[name][member])
}

/// A JSON array of strings.
pub fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .unwrap_or_else(|| panic!("an array, got {value}"))
        .iter()
        .map(|item| item.as_str().expect("a string").to_owned())
        .collect()
}

/// The member names of `value`'s JSON object.
pub fn keys_of<T: Serialize>(value: &T) -> BTreeSet<String> {
    match serde_json::to_value(value).expect("serialize") {
        Value::Object(map) => map.keys().cloned().collect(),
        other => panic!("an object, got {other}"),
    }
}

/// `names` as a set.
pub fn set(names: &[String]) -> BTreeSet<String> {
    names.iter().cloned().collect()
}

/// The wire name of a unit variant or of an externally tagged variant.
pub fn variant_name<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value).expect("serialize") {
        Value::String(name) => name,
        Value::Object(map) if map.len() == 1 => map.keys().next().cloned().unwrap_or_default(),
        other => panic!("a variant, got {other}"),
    }
}

/// Every object key at any depth of `value`.
pub fn all_keys(value: &Value) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    collect_keys(value, &mut keys);
    keys
}

fn collect_keys(value: &Value, keys: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for (key, inner) in map {
                keys.insert(key.clone());
                collect_keys(inner, keys);
            }
        }
        Value::Array(items) => items.iter().for_each(|item| collect_keys(item, keys)),
        _ => {}
    }
}

/// The keys of `value` at any depth that are in `forbidden`.
pub fn forbidden_keys(value: &Value, forbidden: &[&str]) -> Vec<String> {
    all_keys(value)
        .into_iter()
        .filter(|key| forbidden.contains(&key.as_str()))
        .collect()
}
