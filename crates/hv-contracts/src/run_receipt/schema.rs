//! The JSON Schema of `hypervibe.run-receipt/1`, in the lanes2 schema subset
//! the `rocket.app/1` export uses (draft 2020-12; every object strict and
//! every member required, a member that may be empty is `oneOf [<schema>,
//! {"type": "null"}]`, every string with an alphabet and a byte bound, every
//! array with `maxItems`).
//!
//! Hand-written beside the types, as the `rocket.app/1` export is. The export
//! is checked in at `crates/hv-contracts/schema/run-receipt/` and
//! `tests/run_receipt_export.rs` regenerates and compares it, and validates
//! the golden receipts against it.

use serde_json::{Map, Value, json};

use super::record::RUN_RECORD_SCHEMA;
use super::{
    AttemptState, CapacityBasis, ErrorCause, ErrorClass, EstimateBasis, JobPurpose, JobState,
    NotSentCause, RUN_RECEIPT_ATTEMPTS_MAX, RUN_RECEIPT_LINES_MAX, RUN_RECEIPT_SCHEMA, SentOutcome,
    Settlement, UnknownReason, UnverifiedReason, Valuation,
};
use crate::conversation::index::AnsweredVia;
use crate::eval::{Outcome, RejectCategory};
use crate::ident::{
    ALPHABET_TEXT, ALPHABET_TOKEN, ID_MAX_BYTES, NAME_MAX_BYTES, OPERATION_ID_BYTES, TEXT_MAX_BYTES,
};
use crate::identity::PrincipalKind;
use crate::model::{RequestClass, WireEnum};

/// The JSON Schema dialect the export declares.
pub const DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";
/// The export's file name.
pub const FILE_NAME: &str = "run_receipt.schema.json";
/// The evidence schema's file name. It lives outside the receipt directory
/// because `hv.inference/1` owns the read body.
pub const EVIDENCE_FILE_NAME: &str = "usage_evidence.schema.json";
/// The export's title.
pub const TITLE: &str = "Run receipt hypervibe.run-receipt/1 (BEY-7611)";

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

fn short_text() -> Value {
    json!({
        "type": "string",
        "minLength": 1,
        "maxLength": TEXT_MAX_BYTES,
        "x-lanes-max-bytes": TEXT_MAX_BYTES,
        "x-lanes-alphabet": ALPHABET_TEXT
    })
}

fn operation_id() -> Value {
    json!({
        "type": "string",
        "minLength": OPERATION_ID_BYTES,
        "maxLength": OPERATION_ID_BYTES,
        "x-lanes-max-bytes": OPERATION_ID_BYTES,
        "x-lanes-alphabet": ALPHABET_TOKEN
    })
}

fn unsigned() -> Value {
    json!({ "type": "integer", "minimum": 0 })
}

fn count() -> Value {
    json!({ "type": "integer", "minimum": 0, "maximum": u32::MAX })
}

fn signed() -> Value {
    json!({ "type": "integer", "minimum": i64::MIN, "maximum": i64::MAX })
}

fn boolean() -> Value {
    json!({ "type": "boolean" })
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

fn outcome() -> Value {
    let names: Vec<Value> = Outcome::ALL
        .iter()
        .map(|outcome| Value::from(outcome.as_str()))
        .collect();
    json!({ "type": "string", "enum": names })
}

fn principal() -> Value {
    let kinds: Vec<Value> = PrincipalKind::ALL
        .iter()
        .map(|kind| Value::from(kind.as_str()))
        .collect();
    object(vec![
        ("kind", json!({ "type": "string", "enum": kinds })),
        ("id", id()),
        ("org", id()),
    ])
}

/// A git object id ([`GitObjectId`](crate::ports::checkout::GitObjectId)):
/// 40 lowercase hex digits in a SHA-1 repository, 64 in a SHA-256 one. The
/// lanes2 subset has no hex alphabet, so the schema calls it a 40- to
/// 64-byte token and the decoder checks the form, as the `rocket.app/1`
/// export does.
fn git_object_id() -> Value {
    json!({
        "type": "string",
        "minLength": 40,
        "maxLength": 64,
        "x-lanes-max-bytes": 64,
        "x-lanes-alphabet": ALPHABET_TOKEN
    })
}

/// The reason a rejection carries ([`RejectReason`](crate::eval::RejectReason)):
/// a closed category and optional bounded text.
fn reject_reason() -> Value {
    let categories: Vec<Value> = RejectCategory::ALL
        .iter()
        .map(|category| Value::from(category.as_str()))
        .collect();
    object(vec![
        ("category", json!({ "type": "string", "enum": categories })),
        ("text", nullable(short_text())),
    ])
}

/// The one [`Disposition`](crate::eval::Disposition), tagged by `kind`,
/// with `answered_via` present as `null` when Work recorded none (FC-T1).
fn disposition() -> Value {
    json!({ "oneOf": [
        object(vec![
            ("kind", constant("accepted")),
            ("receiver", principal()),
            ("candidate", git_object_id()),
            ("answered_via", nullable(wire::<AnsweredVia>())),
        ]),
        object(vec![
            ("kind", constant("rejected")),
            ("receiver", principal()),
            ("candidate", git_object_id()),
            ("reason", reject_reason()),
            ("answered_via", nullable(wire::<AnsweredVia>())),
        ]),
    ]})
}

fn tokens() -> Value {
    object(vec![
        ("input_tokens", nullable(unsigned())),
        ("output_tokens", nullable(unsigned())),
        ("cache_read_tokens", nullable(unsigned())),
        ("cache_write_tokens", nullable(unsigned())),
        ("reasoning_tokens", nullable(unsigned())),
    ])
}

fn line_cost() -> Value {
    json!({ "oneOf": [
        object(vec![("state", constant("settled")), ("micros", unsigned())]),
        object(vec![
            ("state", constant("estimated")),
            ("micros", unsigned()),
            ("basis", wire::<EstimateBasis>()),
        ]),
        object(vec![("state", constant("unknown")), ("reason", wire::<UnknownReason>())]),
        object(vec![("state", constant("not_sent")), ("cause", wire::<NotSentCause>())]),
    ]})
}

fn memory_events() -> Value {
    object(
        ["low", "high", "max", "oom", "oom_kill", "oom_group_kill"]
            .into_iter()
            .map(|counter| (counter, nullable(unsigned())))
            .collect(),
    )
}

/// `error_cause`: any bounded word, so that a reader keeps a word from a
/// later vocabulary and falls back to the class (BEY-7738). The description
/// lists the words this reader knows.
fn cause_word() -> Value {
    let words: Vec<&str> = ErrorCause::ALL.iter().map(|cause| cause.wire()).collect();
    let mut schema = name();
    if let Value::Object(map) = &mut schema {
        map.insert(
            "description".to_owned(),
            Value::from(format!(
                "receipt-error-cause-v1. Known words: {}. A reader keeps any other word and falls back to error_class.",
                words.join(", ")
            )),
        );
    }
    schema
}

fn job_outcome() -> Value {
    object(vec![
        ("state", wire::<JobState>()),
        ("exit_code", nullable(signed())),
        ("oom_killed", nullable(boolean())),
        ("memory_events", nullable(memory_events())),
        ("error_class", nullable(wire::<ErrorClass>())),
        ("error_cause", nullable(cause_word())),
    ])
}

fn cost_line() -> Value {
    json!({ "oneOf": [
        object(vec![
            ("kind", constant("inference")),
            ("operation_id", nullable(operation_id())),
            ("request_id", nullable(id())),
            ("fact_seq", nullable(unsigned())),
            ("sent", nullable(wire::<SentOutcome>())),
            ("sent_at_us", nullable(signed())),
            ("request_class", nullable(wire::<RequestClass>())),
            ("model", nullable(name())),
            ("valuation", nullable(wire::<Valuation>())),
            ("settlement", nullable(wire::<Settlement>())),
            ("catalog_revision", nullable(name())),
            ("capacity_basis", nullable(wire::<CapacityBasis>())),
            ("holder", nullable(id())),
            ("tokens", tokens()),
            ("cost", line_cost()),
        ]),
        object(vec![
            ("kind", constant("job")),
            ("job", id()),
            ("purpose", nullable(wire::<JobPurpose>())),
            ("outcome", nullable(job_outcome())),
            ("cost", line_cost()),
        ]),
    ]})
}

fn totals() -> Value {
    object(vec![
        ("settled_micros", nullable(unsigned())),
        ("settled_lines", count()),
        ("estimated_micros", nullable(unsigned())),
        ("estimated_lines", count()),
        ("unknown_lines", count()),
        ("complete", boolean()),
        ("tokens", nullable(unsigned())),
    ])
}

fn attempt() -> Value {
    object(vec![
        ("attempt", id()),
        ("operation_id", operation_id()),
        ("number", count()),
        ("state", wire::<AttemptState>()),
        ("operations", array(operation_id(), RUN_RECEIPT_LINES_MAX)),
        ("lines", array(cost_line(), RUN_RECEIPT_LINES_MAX)),
        ("totals", totals()),
    ])
}

fn work_cut() -> Value {
    object(vec![("generation", unsigned()), ("commit", unsigned())])
}

/// The owner's scoped watermark (revision 2): the scope word and the
/// `fact_seq` read through.
fn facts_through() -> Value {
    object(vec![("scope", name()), ("seq", unsigned())])
}

fn coverage() -> Value {
    object(vec![
        ("attribution", wire::<super::AttributionCoverage>()),
        ("hidden_operations", unsigned()),
        ("journal", wire::<super::JournalState>()),
    ])
}

fn usage_evidence() -> Value {
    object(vec![
        ("usage_generation", unsigned()),
        ("facts_through", unsigned()),
        (
            "facts",
            array(
                object(vec![
                    ("fact_seq", unsigned()),
                    ("operation_id", nullable(operation_id())),
                    ("request_id", nullable(id())),
                    ("request_class", nullable(wire::<RequestClass>())),
                    ("model", nullable(name())),
                    ("tokens", tokens()),
                    ("settled_micros", nullable(unsigned())),
                    ("list_micros", nullable(unsigned())),
                    ("valuation", nullable(wire::<Valuation>())),
                    ("settlement", nullable(wire::<Settlement>())),
                    ("catalog_revision", nullable(name())),
                    ("capacity_basis", nullable(wire::<CapacityBasis>())),
                    ("holder", nullable(id())),
                ]),
                RUN_RECEIPT_LINES_MAX,
            ),
        ),
        (
            "journal",
            object(vec![
                ("state", wire::<super::JournalState>()),
                (
                    "rows",
                    array(
                        object(vec![
                            ("operation_id", operation_id()),
                            ("request_id", nullable(id())),
                            ("started_at_us", signed()),
                            ("outcome", wire::<SentOutcome>()),
                        ]),
                        RUN_RECEIPT_LINES_MAX,
                    ),
                ),
            ]),
        ),
        (
            "coverage",
            object(vec![
                ("attribution", wire::<super::AttributionCoverage>()),
                ("hidden_operations", unsigned()),
            ]),
        ),
        ("next", nullable(name())),
    ])
}

/// The schema for the bounded `usage.evidence` owner read.
pub fn evidence_document() -> Value {
    let mut schema = match usage_evidence() {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    schema.insert("$schema".to_owned(), Value::from(DIALECT));
    schema.insert("$id".to_owned(), Value::from(EVIDENCE_FILE_NAME));
    schema.insert(
        "title".to_owned(),
        Value::from("Usage evidence hv.inference/1"),
    );
    Value::Object(schema)
}

/// The file the run record document's schema is exported to.
pub const RECORD_FILE_NAME: &str = "run_record.schema.json";
/// The run record document's title.
pub const RECORD_TITLE: &str = "Run record hypervibe.run-record/1 (the run receipt's Work half)";

fn job_ref() -> Value {
    object(vec![("job", id()), ("purpose", wire::<JobPurpose>())])
}

fn attempt_record() -> Value {
    object(vec![
        (
            "number",
            json!({ "type": "integer", "minimum": 1, "maximum": u32::MAX }),
        ),
        ("operation_id", operation_id()),
        ("state", wire::<AttemptState>()),
        ("operations", array(operation_id(), RUN_RECEIPT_LINES_MAX)),
        ("jobs", array(job_ref(), RUN_RECEIPT_LINES_MAX)),
    ])
}

/// The schema of `hypervibe.run-record/1`, the run record on a wire
/// ([`record`](super::record)), with the dialect, id and title.
pub fn record_document() -> Value {
    let mut schema = match object(vec![
        ("schema", constant(RUN_RECORD_SCHEMA)),
        ("task", id()),
        ("run", id()),
        ("operation_id", operation_id()),
        ("base_revision", nullable(name())),
        ("candidate_revision", nullable(name())),
        ("verdict", nullable(outcome())),
        ("disposition", nullable(disposition())),
        ("work_cut", work_cut()),
        (
            "attempts",
            array(attempt_record(), RUN_RECEIPT_ATTEMPTS_MAX),
        ),
    ]) {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    schema.insert("$schema".to_owned(), Value::from(DIALECT));
    schema.insert("$id".to_owned(), Value::from(RECORD_FILE_NAME));
    schema.insert("title".to_owned(), Value::from(RECORD_TITLE));
    Value::Object(schema)
}

/// The receipt's schema, with the dialect, id and title.
pub fn document() -> Value {
    let mut schema = match object(vec![
        ("schema", constant(RUN_RECEIPT_SCHEMA)),
        (
            "run",
            object(vec![
                ("task", id()),
                ("run", id()),
                ("operation_id", operation_id()),
            ]),
        ),
        ("base_revision", nullable(name())),
        ("candidate_revision", nullable(name())),
        ("verdict", nullable(outcome())),
        ("unverified_reason", nullable(wire::<UnverifiedReason>())),
        ("disposition", nullable(disposition())),
        ("work_cut", work_cut()),
        ("usage_generation", unsigned()),
        ("facts_through", facts_through()),
        ("coverage", coverage()),
        ("attempts", array(attempt(), RUN_RECEIPT_ATTEMPTS_MAX)),
        ("orphans", array(cost_line(), RUN_RECEIPT_LINES_MAX)),
        ("totals", totals()),
    ]) {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    schema.insert("$schema".to_owned(), Value::from(DIALECT));
    schema.insert("$id".to_owned(), Value::from(FILE_NAME));
    schema.insert("title".to_owned(), Value::from(TITLE));
    Value::Object(schema)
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

/// The argument document for the retained action.cost invocation.
pub fn arguments_document() -> Value {
    let mut value = object(vec![("run", id())]);
    let fields = value.as_object_mut().expect("object schema");
    fields.insert("$schema".into(), json!(DIALECT));
    fields.insert("$id".into(), json!("run_receipt_arguments.schema.json"));
    fields.insert("title".into(), json!("Run receipt arguments"));
    value
}
