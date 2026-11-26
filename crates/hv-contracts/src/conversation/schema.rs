//! The JSON Schema export of the Lanes-owned decision documents in this
//! crate: the `lanes.routing/1` sibling ([`super::envelope::RoutedPrompt`]),
//! the re-audience payload ([`super::envelope::InboxReassign`]) and the
//! decisions-index row ([`super::index::IndexRow`]), in the lanes2 schema
//! subset the run receipt and `rocket.app/1` exports use (draft 2020-12;
//! every object strict and every member required, a member that may be
//! empty is `oneOf [<schema>, {"type": "null"}]`, every string with an
//! alphabet and a byte bound, every array with `maxItems`). The one
//! exception is the row's `routing`, which a lane-local row omits and never
//! spells `null` ([`OPTIONAL_MEMBERS`]).
//!
//! The schema states the shape only, as serde decodes it; the routing and
//! row rules ([`super::envelope::Routing::validate`],
//! [`super::index::IndexRow::check`]) are refused by the types, never by
//! the schema. The export is checked in at
//! `crates/hv-contracts/schema/conversation/decision/`;
//! `tests/conversation_decision.rs` regenerates and compares it
//! (`HV_SCHEMA_BLESS=1` rewrites it) and validates the fixtures against it.

use serde_json::{Map, Value, json};

use super::envelope::{ESCALATION_STEPS_MAX, ROUTING_SCHEMA};
use super::index::{
    AnsweredVia, CloseCause, DecisionKind, INDEX_NOTE_MAX_BYTES, INDEX_OPTION_LABEL_MAX_BYTES,
    INDEX_TITLE_MAX_BYTES, OptionRole, Phase,
};
use crate::ident::{
    ALPHABET_TEXT, ALPHABET_TOKEN, ID_MAX_BYTES, LABEL_MAX_BYTES, NAME_MAX_BYTES,
    PROMPT_OPTIONS_MAX, PROMPT_QUESTIONS_MAX,
};
use crate::identity::SubjectKind;
use crate::model::WireEnum;

/// The JSON Schema dialect the export declares.
pub const DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";

/// The `lanes.routing/1` sibling's file name.
pub const ROUTING_FILE: &str = "routing.schema.json";

/// The re-audience payload's file name.
pub const INBOX_REASSIGN_FILE: &str = "inbox_reassign.schema.json";

/// The decisions-index row's file name.
pub const INDEX_ROW_FILE: &str = "index_row.schema.json";

/// The members of the row a document may omit, never spell `null`: only
/// `routing`, absent for a lane-local item. Every other member is required.
pub const OPTIONAL_MEMBERS: [&str; 1] = ["routing"];

fn token(max: usize) -> Value {
    json!({
        "type": "string",
        "minLength": 1,
        "maxLength": max,
        "x-lanes-max-bytes": max,
        "x-lanes-alphabet": ALPHABET_TOKEN
    })
}

fn id() -> Value {
    token(ID_MAX_BYTES)
}

fn name() -> Value {
    token(NAME_MAX_BYTES)
}

fn text(max: usize) -> Value {
    json!({
        "type": "string",
        "minLength": 1,
        "maxLength": max,
        "x-lanes-max-bytes": max,
        "x-lanes-alphabet": ALPHABET_TEXT
    })
}

fn label() -> Value {
    text(LABEL_MAX_BYTES)
}

fn positive_u32() -> Value {
    json!({ "type": "integer", "minimum": 1, "maximum": u32::MAX })
}

fn positive_u64() -> Value {
    json!({ "type": "integer", "minimum": 1, "maximum": u64::MAX })
}

fn unix_ms() -> Value {
    json!({ "type": "integer", "minimum": 0, "maximum": u64::MAX })
}

fn constant(value: &str) -> Value {
    json!({ "const": value })
}

fn nullable(schema: Value) -> Value {
    json!({ "oneOf": [schema, { "type": "null" }] })
}

fn array(items: Value, max: usize) -> Value {
    json!({ "type": "array", "items": items, "maxItems": max })
}

fn wire<E: WireEnum>() -> Value {
    let names: Vec<Value> = E::ALL
        .iter()
        .map(|value| Value::from(value.wire()))
        .collect();
    json!({ "type": "string", "enum": names })
}

/// A strict object: every member required, unknown members refused.
fn object(fields: Vec<(&str, Value)>) -> Value {
    let mut properties = Map::new();
    let mut required = Vec::new();
    for (field, schema) in fields {
        required.push(Value::from(field));
        properties.insert(field.to_owned(), schema);
    }
    json!({
        "type": "object",
        "properties": Value::Object(properties),
        "required": Value::Array(required),
        "additionalProperties": false
    })
}

/// An externally tagged variant: an object with exactly the one member.
fn variant(tag: &str, schema: Value) -> Value {
    object(vec![(tag, schema)])
}

fn lane_identity() -> Value {
    object(vec![
        ("authority", name()),
        ("workspace_id", id()),
        ("lane_id", id()),
    ])
}

fn grant_subject() -> Value {
    let kinds: Vec<Value> = SubjectKind::ALL
        .iter()
        .map(|kind| Value::from(kind.as_str()))
        .collect();
    object(vec![
        ("kind", json!({ "type": "string", "enum": kinds })),
        ("id", id()),
        ("org", id()),
    ])
}

fn audience() -> Value {
    json!({ "oneOf": [variant("subject", grant_subject()), variant("role", id())] })
}

fn escalation_step() -> Value {
    object(vec![("audience", audience()), ("after_s", positive_u32())])
}

fn fallback() -> Value {
    json!({ "oneOf": [constant("keep_waiting"), variant("option", id())] })
}

fn authority() -> Value {
    json!({ "oneOf": [
        variant("engine", id()),
        variant("host", id()),
        constant("service"),
    ]})
}

fn link() -> Value {
    json!({ "oneOf": [
        variant("lane", object(vec![("lane", lane_identity()), ("host", id())])),
        variant("route", token(LABEL_MAX_BYTES)),
    ]})
}

/// The routing block.
pub fn routing() -> Value {
    object(vec![
        ("audience", audience()),
        ("deadline_unix_ms", nullable(positive_u64())),
        ("escalation", array(escalation_step(), ESCALATION_STEPS_MAX)),
        ("escalation_cap_s", nullable(positive_u32())),
        ("fallback", fallback()),
        ("authority", authority()),
        ("link", link()),
        ("mirror", nullable(object(vec![("issue", name())]))),
    ])
}

fn index_key() -> Value {
    json!({ "oneOf": [
        object(vec![
            ("kind", constant("engine")),
            ("session", id()),
            ("request", id()),
        ]),
        object(vec![
            ("kind", constant("host")),
            ("lane", lane_identity()),
            ("prompt", id()),
        ]),
        object(vec![
            ("kind", constant("service")),
            ("module", name()),
            ("item", id()),
        ]),
    ]})
}

fn index_option() -> Value {
    object(vec![
        ("option_id", id()),
        ("label", nullable(text(INDEX_OPTION_LABEL_MAX_BYTES))),
        ("role", nullable(wire::<OptionRole>())),
    ])
}

fn titled(schema: Value, file: &str, title: &str) -> Value {
    let mut map = match schema {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    map.insert("$schema".to_owned(), Value::from(DIALECT));
    map.insert("$id".to_owned(), Value::from(file));
    map.insert("title".to_owned(), Value::from(title));
    Value::Object(map)
}

/// The `lanes.routing/1` sibling document.
pub fn routing_document() -> Value {
    titled(
        object(vec![
            ("schema", constant(ROUTING_SCHEMA)),
            ("prompt_id", id()),
            ("revision", positive_u64()),
            ("routing", routing()),
        ]),
        ROUTING_FILE,
        "Routing block lanes.routing/1 (LNS-FR-15)",
    )
}

/// The re-audience payload.
pub fn inbox_reassign_document() -> Value {
    titled(
        object(vec![
            ("item", id()),
            ("revision", positive_u64()),
            ("to", audience()),
            ("reason", nullable(label())),
        ]),
        INBOX_REASSIGN_FILE,
        "Re-audience payload of command.inbox.reassign (LNS-FR-18)",
    )
}

/// The decisions-index row.
pub fn index_row_document() -> Value {
    let mut row = object(vec![
        ("key", index_key()),
        ("revision", positive_u64()),
        ("lane", nullable(lane_identity())),
        ("lane_label", nullable(label())),
        ("host_id", nullable(id())),
        ("kind", wire::<DecisionKind>()),
        ("title", nullable(text(INDEX_TITLE_MAX_BYTES))),
        (
            "question_count",
            json!({ "type": "integer", "minimum": 1, "maximum": PROMPT_QUESTIONS_MAX }),
        ),
        ("options", array(index_option(), PROMPT_OPTIONS_MAX)),
        ("recommended", nullable(id())),
        ("blocks", nullable(text(INDEX_NOTE_MAX_BYTES))),
        ("undoable", nullable(json!({ "type": "boolean" }))),
        ("effect", nullable(text(INDEX_NOTE_MAX_BYTES))),
        ("expires_at_unix_ms", nullable(positive_u64())),
        ("routing", routing()),
        ("phase", wire::<Phase>()),
        ("close_cause", nullable(wire::<CloseCause>())),
        ("answered_via", nullable(wire::<AnsweredVia>())),
        ("option_id", nullable(id())),
        ("superseded_by", nullable(id())),
        ("opened_at_unix_ms", unix_ms()),
        ("revision_at_unix_ms", unix_ms()),
        ("observed_at_unix_ms", unix_ms()),
    ]);
    // The one member a row may omit: `routing`, absent for a lane-local
    // item and never null (OPTIONAL_MEMBERS).
    if let Some(Value::Array(required)) = row.get_mut("required") {
        required.retain(|member| !OPTIONAL_MEMBERS.contains(&member.as_str().unwrap_or_default()));
    }
    titled(row, INDEX_ROW_FILE, "Decisions-index row (LNS-FR-16)")
}

/// Every exported document, by file name.
pub fn documents() -> Vec<(&'static str, Value)> {
    vec![
        (ROUTING_FILE, routing_document()),
        (INBOX_REASSIGN_FILE, inbox_reassign_document()),
        (INDEX_ROW_FILE, index_row_document()),
    ]
}

/// The checked-in text of a schema: pretty JSON with sorted keys and a final
/// newline, whatever map order serde_json was built with.
pub fn render(schema: &Value) -> String {
    let mut text =
        serde_json::to_string_pretty(&sorted(schema)).unwrap_or_else(|_| String::from("null"));
    text.push('\n');
    text
}

fn sorted(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for key in keys {
                out.insert(key.clone(), sorted(&map[key]));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
        other => other.clone(),
    }
}
