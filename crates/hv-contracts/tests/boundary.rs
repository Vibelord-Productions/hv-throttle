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
//!
//! One value is admitted by ruling, and only in one shape: `lane_agent` as
//! a principal kind. The Result card names its producer and its receiver as
//! [`PrincipalRef`](hv_contracts::identity::PrincipalRef) (RK2, the
//! coordinator's team-record ruling), and `lane_agent` is one of that
//! type's four kinds: it says who produced a candidate, an identity, not a
//! lane surface. The admission holds only for an object whose members are
//! exactly `kind`, `id` and `org` and whose `kind` is exactly the four
//! principal kinds in wire order ([`PRINCIPAL_KINDS`], pinned here against
//! [`PrincipalKind::ALL`]). A fifth kind, another member, another member
//! name or a partial set is caught as before; the sabotage cases prove it.
#![cfg(feature = "conv-rocket-app")]

use hv_contracts::conversation::rocket_app::schema;
use hv_contracts::identity::PrincipalKind;
use serde_json::{Map, Value, json};

/// The principal kinds of [`PrincipalKind`], in wire order, as the
/// boundary admits them. Pinned as text, so a new kind changes this gate
/// on purpose and never slips through it
/// ([`the_admitted_principal_kinds_are_exactly_the_identity_kinds`]).
const PRINCIPAL_KINDS: [&str; 4] = ["person", "device", "machine", "lane_agent"];

/// Whether `map` is a principal reference, exactly: its members are `kind`,
/// `id` and `org`, and its `kind` is the string enum of [`PRINCIPAL_KINDS`]
/// and nothing else.
fn is_principal_reference(map: &Map<String, Value>) -> bool {
    let Some(Value::Object(properties)) = map.get("properties") else {
        return false;
    };
    let mut names: Vec<&str> = properties.keys().map(String::as_str).collect();
    names.sort_unstable();
    names == ["id", "kind", "org"]
        && properties.get("kind") == Some(&json!({ "type": "string", "enum": PRINCIPAL_KINDS }))
}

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
            let principal = is_principal_reference(map);
            if let Some(Value::Object(properties)) = map.get("properties") {
                for (name, sub) in properties {
                    for word in forbidden_words(name) {
                        out.push(format!("{path}: member {name} names {word}"));
                    }
                    // A principal reference's `kind` is exactly the four
                    // principal kinds (checked above): admitted by ruling.
                    if principal && name == "kind" {
                        continue;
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

/// `session/commission_defaults` (hv-agent's own `hv.session/1` read, the
/// coordinator's ruling of 14 November 2026) is NOT a `rocket.app/1`
/// method and its view is NOT a `rocket.app/1` document: the view names a
/// budget (`inference_micro_usd`), and this boundary refuses that word. The
/// method list and the document list are pinned without it, and the
/// detector is shown to catch the view, so registering it in
/// `rocket_app::schema::documents()` turns this gate red (the sabotage leg
/// `sabotage_session_read_boundary.sh` plants exactly that).
// req: EXP-FR-40
#[test]
fn the_session_read_is_outside_rocket_app_and_its_view_would_be_caught() {
    use hv_contracts::conversation::rocket_app::{MethodName, WireEnum as _};
    use hv_contracts::conversation::session_read::{self, METHOD_COMMISSION_DEFAULTS};
    let methods: Vec<&str> = MethodName::ALL.iter().map(|method| method.wire()).collect();
    assert!(
        !methods.contains(&METHOD_COMMISSION_DEFAULTS),
        "OBSERVED {METHOD_COMMISSION_DEFAULTS} in the rocket.app/1 method list; EXPECTED it absent"
    );
    assert!(
        !methods
            .iter()
            .any(|method| method.contains("commission_defaults")),
        "{methods:?}"
    );
    let names: Vec<String> = schema::documents()
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert!(
        !names
            .iter()
            .any(|name| name.contains("commission_defaults") || name.contains("session_read")),
        "OBSERVED a session read document among rocket.app/1's: {names:?}; EXPECTED none"
    );
    let mut found = Vec::new();
    for (name, document) in session_read::schema::documents() {
        hits(&document, &name, &mut found);
    }
    assert!(
        found
            .iter()
            .any(|hit| hit.contains("inference_micro_usd names usd")),
        "OBSERVED {found:?}; EXPECTED the detector to catch the view's budget word"
    );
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

#[test]
fn the_admitted_principal_kinds_are_exactly_the_identity_kinds() {
    let kinds: Vec<&str> = PrincipalKind::ALL
        .iter()
        .map(|kind| kind.as_str())
        .collect();
    assert_eq!(kinds, PRINCIPAL_KINDS);
}

/// The path of every principal reference in `schema`.
fn principal_paths(schema: &Value, path: &str, out: &mut Vec<String>) {
    match schema {
        Value::Object(map) => {
            if is_principal_reference(map) {
                out.push(path.to_owned());
            }
            if let Some(Value::Object(properties)) = map.get("properties") {
                for (name, sub) in properties {
                    principal_paths(sub, &format!("{path}/properties/{name}"), out);
                }
            }
            if let Some(items) = map.get("items") {
                principal_paths(items, &format!("{path}/items"), out);
            }
            if let Some(Value::Array(options)) = map.get("oneOf") {
                for (index, option) in options.iter().enumerate() {
                    principal_paths(option, &format!("{path}/oneOf/{index}"), out);
                }
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                principal_paths(item, &format!("{path}/{index}"), out);
            }
        }
        _ => {}
    }
}

#[test]
fn the_admission_is_reached_only_at_the_result_cards_principals() {
    let mut found = Vec::new();
    for (name, document) in schema::documents() {
        principal_paths(&document, &name, &mut found);
    }
    // The card carries both principals, so the admission is not vacuous.
    assert!(
        found
            .iter()
            .any(|path| path.ends_with("/properties/producer")),
        "no producer reference in {found:?}"
    );
    assert!(
        found
            .iter()
            .any(|path| path.ends_with("/properties/receiver/oneOf/0")),
        "no receiver reference in {found:?}"
    );
    // Any other place a principal reference appears must revisit this gate.
    let elsewhere: Vec<&String> = found
        .iter()
        .filter(|path| {
            !path.ends_with("/properties/producer")
                && !path.ends_with("/properties/receiver/oneOf/0")
        })
        .collect();
    assert!(elsewhere.is_empty(), "{elsewhere:?}");
}

#[test]
fn only_an_exact_principal_reference_carries_lane_agent() {
    let kinds = json!({ "type": "string", "enum": PRINCIPAL_KINDS });
    let token = json!({ "type": "string" });
    let principal = |kind: &Value| {
        json!({
            "type": "object",
            "properties": { "kind": kind, "id": token, "org": token },
            "required": ["kind", "id", "org"],
            "additionalProperties": false
        })
    };
    let fifth = json!({
        "type": "string",
        "enum": ["person", "device", "machine", "lane_agent", "lane_picker"]
    });
    let partial = json!({ "type": "string", "enum": ["person", "lane_agent"] });
    let planted = json!({
        "type": "object",
        "properties": {
            "producer": principal(&kinds),
            "receiver": { "oneOf": [principal(&kinds), { "type": "null" }] },
            "fifth": principal(&fifth),
            "partial": principal(&partial),
            "role": {
                "type": "object",
                "properties": { "role": kinds, "id": token, "org": token }
            },
            "wider": {
                "type": "object",
                "properties": { "kind": kinds, "id": token, "org": token, "board": token }
            }
        }
    });
    let mut found = Vec::new();
    hits(&planted, "planted", &mut found);
    found.sort();
    let mut expected = [
        "planted/properties/fifth/properties/kind: value lane_agent names lane",
        "planted/properties/fifth/properties/kind: value lane_picker names lane",
        "planted/properties/partial/properties/kind: value lane_agent names lane",
        "planted/properties/role/properties/role: value lane_agent names lane",
        "planted/properties/wider: member board names board",
        "planted/properties/wider/properties/kind: value lane_agent names lane",
    ];
    expected.sort_unstable();
    assert_eq!(found, expected);
}
