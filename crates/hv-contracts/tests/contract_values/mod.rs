//! The committed copies of the Rocket! contract values, and small JSON
//! helpers the drift tests share. The drift tests compare serde names with
//! these lists, so a renamed field or variant fails here (PRD RKT-CF-4).
//!
//! Two copies are pinned verbatim to the settings registry at bw-tools
//! `3f5742997d`: `tests/fixtures/rocket-contract-values.json` (its
//! `contract.values`, with its source recorded) and
//! `tests/fixtures/settings-registry.contract.json` (the same values as the
//! protocol tests read them). The amendments overlay, `amendments.json`
//! beside this file, holds the words this repository carries ahead of the
//! registry, each with its authority and its ticket. Every drift test reads
//! the copies through [`values`] and [`registry`], which apply the overlay;
//! only the verbatim check reads [`pinned_values`] and [`pinned_registry`].
//! The overlay also registers new contract values with their authority and
//! ticket. A registration refuses a name already present in a pinned copy.
//! An amendment whose word a copy already carries is refused, so re-pinning
//! to a registry that has the word retires the amendment instead of
//! doubling it.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A file under `hv-contracts`' root, as JSON. The root is reached from the
/// including crate's manifest directory through `../hv-contracts`, so a
/// sibling crate under `crates/` (such as `hv-engine`, through `#[path]`)
/// reads the same copies and the same overlay.
fn json(relative: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../hv-contracts")
        .join(relative);
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("{relative} is JSON: {error}"))
}

/// The `values` member of `tests/fixtures/rocket-contract-values.json`,
/// verbatim. Only the verbatim check reads it; drift tests read [`values`].
pub fn pinned_values() -> Value {
    let document = json("tests/fixtures/rocket-contract-values.json");
    assert_eq!(
        document["source"]["commit"], "3f5742997de2a2465ff3b44bdbb2b14b0b7a7d3b",
        "the fixture is pinned to the landed registry"
    );
    document["values"].clone()
}

/// The contract values the drift tests read: [`pinned_values`] with the
/// amendments overlay applied.
pub fn values() -> Value {
    let mut values = pinned_values();
    amend(&mut values);
    values
}

/// `tests/fixtures/settings-registry.contract.json`, the whole document,
/// verbatim. Only the verbatim check reads it; drift tests read
/// [`registry`].
pub fn pinned_registry() -> Value {
    let document = json("tests/fixtures/settings-registry.contract.json");
    let source = document["source"].as_str().unwrap_or_default();
    assert!(
        source.starts_with("bwllaming/bw-tools 3f5742997d, "),
        "the registry copy is pinned to the landed registry: {source}"
    );
    document
}

/// The registry document the drift tests read: [`pinned_registry`] with the
/// amendments overlay applied to its `values`.
pub fn registry() -> Value {
    let mut registry = pinned_registry();
    amend(&mut registry["values"]);
    registry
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

/// The keys of an amendment row: exactly these, each a non-empty string.
pub const AMENDMENT_KEYS: [&str; 7] = [
    "value",
    "member",
    "after",
    "add",
    "owner",
    "authority",
    "tracking",
];

/// The keys of the overlay document.
const OVERLAY_KEYS: [&str; 4] = ["note", "amendments", "registrations", "rocket_app_words"];

/// A new contract value absent from the pinned registry. Every member is a
/// closed vocabulary; provenance applies to the complete registration.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    /// The new contract value's name.
    pub value: String,
    /// Its vocabulary lists, in wire order.
    pub members: BTreeMap<String, Vec<String>>,
    /// The contract value's owner.
    pub owner: String,
    /// The decision that authorizes the contract value.
    pub authority: String,
    /// The ticket that tracks it.
    pub tracking: String,
}

/// Parse new registrations, refusing unknown fields, missing provenance,
/// empty vocabularies, empty words, and duplicate words.
pub fn parse_registrations(document: &Value) -> Result<Vec<Registration>, String> {
    let Some(rows) = document.get("registrations") else {
        return Ok(Vec::new());
    };
    let registrations: Vec<Registration> =
        serde_json::from_value(rows.clone()).map_err(|error| error.to_string())?;
    for row in &registrations {
        if [&row.value, &row.owner, &row.authority, &row.tracking]
            .iter()
            .any(|field| field.trim().is_empty())
            || row.members.is_empty()
            || row.members.iter().any(|(member, words)| {
                member.trim().is_empty()
                    || words.is_empty()
                    || words.iter().any(|word| word.trim().is_empty())
                    || words.iter().collect::<BTreeSet<_>>().len() != words.len()
            })
        {
            return Err(format!(
                "registration `{}` is incomplete or repeats a word",
                row.value
            ));
        }
    }
    Ok(registrations)
}

/// Add new contract values, refusing a name already present. A registry
/// that carries a value requires retirement of its registration overlay.
pub fn try_register_with(values: &mut Value, registrations: &[Registration]) -> Result<(), String> {
    let values = values.as_object_mut().ok_or("values is not an object")?;
    for row in registrations {
        if values.contains_key(&row.value) {
            return Err(format!(
                "{} already exists: retire the registration",
                row.value
            ));
        }
        values.insert(
            row.value.clone(),
            serde_json::to_value(&row.members).map_err(|error| error.to_string())?,
        );
    }
    Ok(())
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
    /// The contract value's owner.
    pub owner: String,
    /// The decision that carries the word ahead of the registry.
    pub authority: String,
    /// The ticket that tracks it.
    pub tracking: String,
}

/// The overlay document, `amendments.json` beside this file.
pub fn overlay() -> Value {
    json("tests/contract_values/amendments.json")
}

/// The amendments of an overlay document, in order. Refused when the
/// document or a row has a key outside its fixed set (a misspelled key), or
/// a row lacks a key or holds an empty or non-string one.
pub fn parse_amendments(document: &Value) -> Result<Vec<Amendment>, String> {
    let object = document.as_object().ok_or("the overlay is not an object")?;
    if let Some(key) = object
        .keys()
        .find(|key| !OVERLAY_KEYS.contains(&key.as_str()))
    {
        return Err(format!("the overlay has the unknown key `{key}`"));
    }
    let rows = document["amendments"]
        .as_array()
        .ok_or("the overlay lists no amendments")?;
    let mut amendments = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        let row = row
            .as_object()
            .ok_or_else(|| format!("amendment {index} is not an object"))?;
        if let Some(key) = row
            .keys()
            .find(|key| !AMENDMENT_KEYS.contains(&key.as_str()))
        {
            return Err(format!("amendment {index} has the unknown key `{key}`"));
        }
        let field = |name: &str| {
            row.get(name)
                .and_then(Value::as_str)
                .filter(|text| !text.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| format!("amendment {index} names no `{name}`"))
        };
        amendments.push(Amendment {
            value: field("value")?,
            member: field("member")?,
            after: field("after")?,
            add: field("add")?,
            owner: field("owner")?,
            authority: field("authority")?,
            tracking: field("tracking")?,
        });
    }
    Ok(amendments)
}

/// The overlay's amendments, in order. Panics on a malformed overlay.
pub fn amendments() -> Vec<Amendment> {
    parse_amendments(&overlay())
        .unwrap_or_else(|problem| panic!("the amendments overlay is malformed: {problem}"))
}

/// Apply `amendments` in order to `values`, a copy of the registry's
/// `values` member. A row may follow a word the copy carries or a word an
/// earlier row added, never a later row's. Refused when a list already
/// carries a new word (the copy caught up: retire the amendment) or does not
/// carry the word it follows.
pub fn try_amend_with(values: &mut Value, amendments: &[Amendment]) -> Result<(), String> {
    for amendment in amendments {
        // The protocol-only pinned copy omits hooks.classes. Restore this
        // donor row from the full pinned copy before applying X9; neither
        // verbatim fixture changes, and stale overlays still fail.
        if amendment.value == "hooks.classes" && values.get(&amendment.value).is_none() {
            values[&amendment.value] = pinned_values()[&amendment.value].clone();
        }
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

/// Apply the overlay's amendments to `values` ([`try_amend_with`]).
pub fn try_amend(values: &mut Value) -> Result<(), String> {
    try_amend_with(values, &amendments())?;
    try_register_with(values, &parse_registrations(&overlay())?)
}

/// [`try_amend`], panicking on a refusal.
pub fn amend(values: &mut Value) {
    if let Err(problem) = try_amend(values) {
        panic!("the amendments overlay does not apply: {problem}");
    }
}
