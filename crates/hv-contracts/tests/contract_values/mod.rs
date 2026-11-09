//! The committed copy of the Rocket! contract values
//! (`tests/fixtures/rocket-contract-values.json`, a verbatim copy of the
//! settings registry's `contract.values` at bw-tools `3f5742997d`), and
//! small JSON helpers the drift tests share. The drift tests compare serde
//! names with these lists, so a renamed field or variant fails here (PRD
//! RKT-CF-4).
//!
//! The amendments overlay (`amendments.json` beside this file) holds the
//! words this repository carries ahead of the registry, each with its
//! authority. [`amend`] applies it over a copy of the `values` member; the
//! pinned copies themselves stay verbatim. An amendment whose word a copy
//! already carries is refused, so re-pinning to a registry that has the
//! word retires the amendment instead of doubling it.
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

/// One amendment of the overlay: the word `add` joins the list
/// `values[value][member]` right after the word `after`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Amendment {
    /// The contract value, such as `exec.exit_reasons`.
    pub value: String,
    /// The member of the contract value that holds the list.
    pub member: String,
    /// The word the new one follows.
    pub after: String,
    /// The new word.
    pub add: String,
}

/// The amendments of `amendments.json`, in order. Each must name its
/// authority.
pub fn amendments() -> Vec<Amendment> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/contract_values/amendments.json");
    let text = fs::read_to_string(path).expect("read the amendments overlay");
    let document: Value = serde_json::from_str(&text).expect("the overlay is JSON");
    document["amendments"]
        .as_array()
        .expect("the overlay lists its amendments")
        .iter()
        .map(|row| {
            let field = |name: &str| {
                row[name]
                    .as_str()
                    .filter(|text| !text.is_empty())
                    .unwrap_or_else(|| panic!("an amendment names its {name}: {row}"))
                    .to_owned()
            };
            // The authority is read only to require it.
            field("authority");
            Amendment {
                value: field("value"),
                member: field("member"),
                after: field("after"),
                add: field("add"),
            }
        })
        .collect()
}

/// Apply every amendment to `values`, a copy of the registry's `values`
/// member. Refused when a list already carries the new word (the copy
/// caught up: retire the amendment) or does not carry the word it follows.
pub fn try_amend(values: &mut Value) -> Result<(), String> {
    for amendment in amendments() {
        let at = format!("{}.{}", amendment.value, amendment.member);
        let list = values
            .get_mut(amendment.value.as_str())
            .and_then(|value| value.get_mut(amendment.member.as_str()))
            .and_then(Value::as_array_mut)
            .ok_or_else(|| format!("{at} is not a list"))?;
        if list
            .iter()
            .any(|word| word.as_str() == Some(amendment.add.as_str()))
        {
            return Err(format!(
                "{at} already carries `{}`: retire the amendment",
                amendment.add
            ));
        }
        let position = list
            .iter()
            .position(|word| word.as_str() == Some(amendment.after.as_str()))
            .ok_or_else(|| format!("{at} has no `{}` to follow", amendment.after))?;
        list.insert(position + 1, Value::from(amendment.add.as_str()));
    }
    Ok(())
}

/// [`try_amend`], panicking on a refusal.
pub fn amend(values: &mut Value) {
    if let Err(problem) = try_amend(values) {
        panic!("the amendments overlay does not apply: {problem}");
    }
}
