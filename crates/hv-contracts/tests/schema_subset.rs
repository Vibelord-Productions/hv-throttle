//! Spec 1.14 (f): the export stays inside the lanes2 schema subset plus
//! Rocket!'s registered reason pattern and annotation, every
//! wire enum agrees with serde, every fixture validates against its
//! document, every tagged variant of every document is covered by a
//! fixture, and the body module never decodes into a dynamic JSON value.
#![cfg(feature = "conv-rocket-app")]

mod common;
mod contract_values;

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::fs;
use std::path::Path;

use hv_contracts::conversation::rocket_app::schema::{self, WireSchema};
use hv_contracts::conversation::rocket_app::word4::{
    ABSENT_ONLY_MEMBERS, AbsentOnlyMember, ListedValue, WORD4_VALUES,
};
use hv_contracts::conversation::rocket_app::word5::WORD5_MEMBERS;
use hv_contracts::conversation::rocket_app::word6::WORD6_MEMBERS;
use hv_contracts::conversation::rocket_app::word7::{WORD7_MEMBERS, WORD7_VALUES};
use hv_contracts::conversation::rocket_app::word8::{WORD8_MEMBERS, WORD8_VALUES};
use hv_contracts::conversation::rocket_app::word9::{WORD9_MEMBERS, WORD9_VALUES};
use hv_contracts::conversation::rocket_app::word10::WORD10_MEMBERS;
use hv_contracts::conversation::rocket_app::word12::{WORD12_MEMBERS, WORD12_VALUES};
use hv_contracts::conversation::rocket_app::*;
use hv_contracts::ident::{is_payload_digest, is_text_char, is_token_byte};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

/// The keywords of the subset (lanes2 `validator.rs` `ANNOTATIONS` and
/// `ASSERTIONS`, less `$ref`, `allOf` and `x-lanes-civil-time`), plus
/// Rocket!'s registered reason pattern and annotation.
const ALLOWED: &[&str] = &[
    "$schema",
    "$id",
    "title",
    "description",
    "type",
    "properties",
    "required",
    "additionalProperties",
    "enum",
    "pattern",
    "x-hv-registered",
    "const",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "maxItems",
    "items",
    "oneOf",
    "x-lanes-max-bytes",
    "x-lanes-alphabet",
];

const REASON_PATTERN: &str = "^[a-z][a-z0-9_]*$";

fn is_reason_word(word: &str) -> bool {
    let mut bytes = word.bytes();
    bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

fn registered_reason_schema(map: &serde_json::Map<String, Value>) -> bool {
    let Some(words) = map.get("x-hv-registered").and_then(Value::as_array) else {
        return false;
    };
    let mut seen = BTreeSet::new();
    map.get("type").and_then(Value::as_str) == Some("string")
        && map.get("pattern").and_then(Value::as_str) == Some(REASON_PATTERN)
        && !map.contains_key("enum")
        && !words.is_empty()
        && words.iter().all(|word| {
            word.as_str()
                .is_some_and(|word| is_reason_word(word) && seen.insert(word))
        })
}

/// AR-3's optional members. Every member of the subset is required, except
/// one named member at exactly one place each; it may be absent, and when
/// present it is never null.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Optional {
    /// No member may be absent here.
    Never,
    /// `schema` at the initialize result's body: emitted only when
    /// `schema/digests` is granted.
    InitializeResult,
    /// `withdrawn` at an approval item's body (V8.9, the coordinator's
    /// ruling: on the wire, never persisted): set only when recovery withdrew
    /// the approval and omitted otherwise, so a reader from before V8.9
    /// meets it only on a withdrawn approval. A required member that is null
    /// when unset would put it on every approval and break that reader on
    /// all of them.
    ApprovalItem,
    /// `turns` at the `thread/read` and `thread/page_from` results' body (the
    /// read-turn row, TURN-END-READ-TURN m1): on the wire only, never
    /// journaled, and filled only on a connection granted
    /// `thread/read_turns`, so a reader from before it never meets it. A
    /// required member, null when unset, would be on every page and break that
    /// reader on all of them.
    ThreadReadResult,
}

impl Optional {
    /// The one member this place lets be absent.
    fn member(self) -> Option<&'static str> {
        match self {
            Self::Never => None,
            Self::InitializeResult => Some("schema"),
            Self::ApprovalItem => Some("withdrawn"),
            Self::ThreadReadResult => Some("turns"),
        }
    }

    /// The context a `oneOf` alternative opens for its `body`.
    fn of_alternative(option: &Value) -> Self {
        let tag = |key: &str| {
            option
                .get("properties")
                .and_then(Value::as_object)
                .and_then(|properties| properties.get(key))
                .and_then(|value| value.get("const"))
                .and_then(Value::as_str)
        };
        if tag("method") == Some("initialize") {
            Self::InitializeResult
        } else if matches!(tag("method"), Some("thread/read" | "thread/page_from")) {
            Self::ThreadReadResult
        } else if tag("kind") == Some("approval") {
            Self::ApprovalItem
        } else {
            Self::Never
        }
    }
}

/// Whether a member schema admits JSON null.
fn admits_null(schema: &Value) -> bool {
    let typed_null = match schema.get("type") {
        Some(Value::String(name)) => name == "null",
        Some(Value::Array(names)) => names.iter().any(|name| name == "null"),
        _ => false,
    };
    let listed_null = schema
        .get("enum")
        .and_then(Value::as_array)
        .is_some_and(|values| values.iter().any(Value::is_null));
    let alternative_null = schema
        .get("oneOf")
        .and_then(Value::as_array)
        .is_some_and(|options| options.iter().any(admits_null));
    typed_null || listed_null || alternative_null || schema.get("const") == Some(&Value::Null)
}

/// Every rule of spec 1.14 (f) that `schema` breaks, with its path.
fn subset_violations(schema: &Value, path: &str, out: &mut Vec<String>) {
    subset_violations_with_context(schema, path, Optional::Never, out);
}

fn subset_violations_with_context(
    schema: &Value,
    path: &str,
    optional: Optional,
    out: &mut Vec<String>,
) {
    let Some(map) = schema.as_object() else {
        out.push(format!("{path}: schema is not an object"));
        return;
    };
    for key in map.keys() {
        if !ALLOWED.contains(&key.as_str()) {
            out.push(format!("{path}: keyword {key} outside the subset"));
        }
    }
    if (map.contains_key("pattern") || map.contains_key("x-hv-registered"))
        && !registered_reason_schema(map)
    {
        out.push(format!("{path}: invalid registered reason schema"));
    }
    match map.get("type").and_then(Value::as_str) {
        Some("object") => {
            if map.get("additionalProperties") != Some(&Value::Bool(false)) {
                out.push(format!(
                    "{path}: object without additionalProperties: false"
                ));
            }
            let required: BTreeSet<&str> = map
                .get("required")
                .and_then(Value::as_array)
                .map(|names| names.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            if let Some(properties) = map.get("properties").and_then(Value::as_object) {
                for (name, member) in properties {
                    if required.contains(name.as_str()) {
                        continue;
                    }
                    // AR-3 permits one optional member at each `Optional` place:
                    // the alternative's `body`, never the alternative itself.
                    let at_body = path.ends_with("/properties/body");
                    if !at_body || optional.member() != Some(name.as_str()) {
                        out.push(format!("{path}: member {name} is not required"));
                    } else if admits_null(member) {
                        out.push(format!(
                            "{path}: optional member {name} admits null (absent, never null)"
                        ));
                    }
                }
            }
        }
        Some("string") => {
            let fixed = map.contains_key("const") || map.contains_key("enum");
            match map.get("x-lanes-alphabet").and_then(Value::as_str) {
                None if !fixed && !registered_reason_schema(map) => {
                    out.push(format!("{path}: string without an alphabet"));
                }
                Some(alphabet @ ("token" | "text" | "payload-digest")) => {
                    let bytes = map.get("x-lanes-max-bytes").and_then(Value::as_u64);
                    if bytes.is_none() {
                        out.push(format!(
                            "{path}: {alphabet} string without x-lanes-max-bytes"
                        ));
                    }
                    if alphabet == "token" && map.get("maxLength").and_then(Value::as_u64) != bytes
                    {
                        out.push(format!(
                            "{path}: token maxLength differs from its byte bound"
                        ));
                    }
                }
                Some(other) => out.push(format!("{path}: unknown alphabet {other}")),
                None => {}
            }
        }
        Some("array") if !map.contains_key("maxItems") => {
            out.push(format!("{path}: array without maxItems"));
        }
        _ => {}
    }
    if let Some(properties) = map.get("properties").and_then(Value::as_object) {
        for (name, sub) in properties {
            subset_violations_with_context(
                sub,
                &format!("{path}/properties/{name}"),
                if name == "body" {
                    optional
                } else {
                    Optional::Never
                },
                out,
            );
        }
    }
    if let Some(items) = map.get("items") {
        subset_violations_with_context(items, &format!("{path}/items"), Optional::Never, out);
    }
    if let Some(options) = map.get("oneOf").and_then(Value::as_array) {
        for (index, option) in options.iter().enumerate() {
            subset_violations_with_context(
                option,
                &format!("{path}/oneOf/{index}"),
                Optional::of_alternative(option),
                out,
            );
        }
    }
}

/// The exported schema of a type word 4's table names, by the table's name.
fn listed_type_schema(type_name: &str) -> Option<Value> {
    match type_name {
        "ResultRequest" => Some(ResultRequest::schema()),
        "ResultCost" => Some(ResultCost::schema()),
        "ResultCard" => Some(ResultCard::schema()),
        "ToolBody" => Some(ToolBody::schema()),
        "ErrorBody" => Some(ErrorBody::schema()),
        "ArtifactBody" => Some(ArtifactBody::schema()),
        "MessageBody" => Some(MessageBody::schema()),
        "TurnState" => Some(TurnState::schema()),
        // Word 7's rows (VIBE-3724 and VIBE-3726).
        "ServerRequest" => Some(ServerRequest::schema()),
        "ApprovalBody" => Some(ApprovalBody::schema()),
        "Item" => Some(Item::schema()),
        "ApprovalDecision" => Some(ApprovalDecision::schema()),
        "ToolOperation" => Some(ToolOperation::schema()),
        "ItemKind" => Some(ItemKind::schema()),
        // Word 8's listed value (model_declined) is on exec's ExitReason.
        "ExitReason" => Some(ExitReason::schema()),
        _ => None,
    }
}

/// Whether `node` is the row type's object: equal to its schema, or an
/// object with the same member names and the same required list. The second
/// form holds the type where a document wraps it (a document's root carries
/// `$id`, `$schema` and `title`) or narrows one member (`rpc_request` holds a
/// server request per payload kind), as word 7's `Item` and `ServerRequest`
/// rows need; word 4's rows are equal nodes and read as before.
fn same_shape(node: &Value, type_schema: &Value) -> bool {
    if node == type_schema {
        return true;
    }
    let names = |schema: &Value| {
        schema
            .get("properties")
            .and_then(Value::as_object)
            .map(|properties| properties.keys().cloned().collect::<BTreeSet<_>>())
    };
    let required = |schema: &Value| schema.get("required").cloned();
    match (names(node), names(type_schema)) {
        (Some(left), Some(right)) => left == right && required(node) == required(type_schema),
        _ => false,
    }
}

/// Every node of `schema` with its path, spelled as `subset_violations`
/// spells it.
fn nodes<'a>(schema: &'a Value, path: String, out: &mut Vec<(String, &'a Value)>) {
    if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
        for (name, sub) in properties {
            nodes(sub, format!("{path}/properties/{name}"), out);
        }
    }
    if let Some(items) = schema.get("items") {
        nodes(items, format!("{path}/items"), out);
    }
    if let Some(options) = schema.get("oneOf").and_then(Value::as_array) {
        for (index, option) in options.iter().enumerate() {
            nodes(option, format!("{path}/oneOf/{index}"), out);
        }
    }
    out.push((path, schema));
}

/// Word 4's absent-only table read against the documents (the coordinator's
/// decision of 21 November 2026, option B; rocket-review's E1 and E2). The
/// table admits a member where a node of a document is the row type's own
/// schema and the row's object inside it holds the member as optional.
/// Returns the "member is not required" lines the table admits, and the
/// table's own findings: a stale row (its member is optional nowhere), a
/// listed member that admits null, a row on an older-readers kind (Thread),
/// and a row of a type the gate cannot find a schema for.
fn absent_only_exceptions(
    documents: &[(String, Value)],
    rows: &[AbsentOnlyMember],
    schema_of: &dyn Fn(&str) -> Option<Value>,
) -> (BTreeSet<String>, Vec<String>) {
    let mut admitted = BTreeSet::new();
    let mut findings = Vec::new();
    let mut all = Vec::new();
    for (name, document) in documents {
        nodes(document, name.clone(), &mut all);
    }
    for row in rows {
        let row_name = format!("word-4 row {}.{}", row.type_name, row.member);
        if row.type_name == "Thread" {
            findings.push(format!(
                "{row_name}: Thread is a kind older readers read under the old word (E2)"
            ));
            continue;
        }
        if row.document != "rocket.app/1" {
            continue;
        }
        let Some(type_schema) = schema_of(row.type_name) else {
            findings.push(format!("{row_name}: the gate has no schema for the type"));
            continue;
        };
        let mut found = 0usize;
        for (path, node) in &all {
            if !same_shape(node, &type_schema) {
                continue;
            }
            let Some(object) = node.pointer(row.pointer) else {
                continue;
            };
            let required = object
                .get("required")
                .and_then(Value::as_array)
                .is_some_and(|names| names.iter().any(|name| name == row.member));
            let Some(member) = object
                .get("properties")
                .and_then(|properties| properties.get(row.member))
            else {
                continue;
            };
            if required {
                continue;
            }
            found += 1;
            let at = format!("{path}{}", row.pointer);
            if admits_null(member) {
                findings.push(format!(
                    "{at}: listed member {} admits null (absent, never null)",
                    row.member
                ));
            }
            admitted.insert(format!("{at}: member {} is not required", row.member));
        }
        if found == 0 {
            findings.push(format!(
                "{row_name}: no document holds it as an optional member (a stale row)"
            ));
        }
    }
    (admitted, findings)
}

#[test]
fn every_document_stays_inside_the_subset() {
    let mut violations = Vec::new();
    let documents = schema::documents();
    for (name, document) in &documents {
        subset_violations(document, name, &mut violations);
    }
    // Word 4's rows, word 5's one row, word 6's rows, word 7's rows, word
    // 8's rows, word 9's rows, word 10's rows and word 12's rows are the only
    // optional members admitted beyond older places.
    let rows: Vec<AbsentOnlyMember> = ABSENT_ONLY_MEMBERS
        .iter()
        .chain(WORD5_MEMBERS)
        .chain(WORD6_MEMBERS)
        .chain(WORD7_MEMBERS)
        .chain(WORD8_MEMBERS)
        .chain(WORD9_MEMBERS)
        .chain(WORD10_MEMBERS)
        .chain(WORD12_MEMBERS)
        .copied()
        .collect();
    let (admitted, findings) = absent_only_exceptions(&documents, &rows, &listed_type_schema);
    violations.retain(|line| !admitted.contains(line));
    violations.extend(findings);
    subset_violations(
        &hv_contracts::identity::device_grant::schema::document(),
        "device_grants",
        &mut violations,
    );
    assert!(violations.is_empty(), "{}", violations.join("\n"));
}

#[test]
fn the_subset_check_catches_planted_violations() {
    let planted = serde_json::json!({
        "type": "object",
        "properties": {
            "a": { "type": "string" },
            "b": { "type": "array", "items": { "type": "integer" } },
            "c": { "$ref": "x.schema.json" },
            "d": { "type": "string", "x-lanes-alphabet": "token", "maxLength": 4 },
            "e": { "type": "object", "properties": {}, "required": [] }
        },
        "required": ["a", "b", "c", "d"]
    });
    let mut violations = Vec::new();
    subset_violations(&planted, "planted", &mut violations);
    let expected = [
        "planted: object without additionalProperties: false",
        "planted: member e is not required",
        "planted/properties/a: string without an alphabet",
        "planted/properties/b: array without maxItems",
        "planted/properties/c: keyword $ref outside the subset",
        "planted/properties/d: token string without x-lanes-max-bytes",
        "planted/properties/d: token maxLength differs from its byte bound",
        "planted/properties/e: object without additionalProperties: false",
    ];
    for line in expected {
        assert!(
            violations.iter().any(|found| found == line),
            "missed {line}: {violations:?}"
        );
    }
    assert_eq!(violations.len(), expected.len(), "{violations:?}");
}

#[test]
fn the_schema_exception_only_allows_schema_at_the_initialize_result_body() {
    let planted = serde_json::json!({
        "type": "object",
        "properties": {
            "result": {
                "oneOf": [{
                    "type": "object",
                    "properties": {
                        "method": { "const": "initialize" },
                        "body": {
                            "type": "object",
                            "properties": {
                                "schema": {
                                    "type": "object",
                                    "properties": {},
                                    "required": [],
                                    "additionalProperties": false
                                },
                                "optional_twin": { "const": "planted" }
                            },
                            "required": [],
                            "additionalProperties": false
                        }
                    },
                    "required": ["method", "body"],
                    "additionalProperties": false
                }]
            }
        },
        "required": ["result"],
        "additionalProperties": false
    });
    let mut violations = Vec::new();
    subset_violations(&planted, "rpc_response", &mut violations);
    assert_eq!(
        violations,
        [
            "rpc_response/properties/result/oneOf/0/properties/body: member optional_twin is not required"
        ]
    );
}

#[test]
fn the_schema_exception_rejects_schema_at_a_sibling_path() {
    let planted = serde_json::json!({
        "type": "object",
        "properties": {
            "result": {
                "oneOf": [{
                    "type": "object",
                    "properties": {
                        "method": { "const": "initialize" },
                        "body": {
                            "type": "object",
                            "properties": {},
                            "required": [],
                            "additionalProperties": false
                        },
                        "sibling": {
                            "type": "object",
                            "properties": {
                                "schema": { "const": "planted" }
                            },
                            "required": [],
                            "additionalProperties": false
                        }
                    },
                    "required": ["method", "body", "sibling"],
                    "additionalProperties": false
                }]
            }
        },
        "required": ["result"],
        "additionalProperties": false
    });
    let mut violations = Vec::new();
    subset_violations(&planted, "rpc_response", &mut violations);
    assert_eq!(
        violations,
        [
            "rpc_response/properties/result/oneOf/0/properties/sibling: member schema is not required"
        ]
    );
}

/// An item-shaped document with one `oneOf` alternative tagged `kind`, its
/// `body` carrying `members`, required only as `required` names.
fn planted_item(kind: &str, members: Value, required: &[&str]) -> Value {
    serde_json::json!({
        "type": "object",
        "properties": {
            "body": {
                "oneOf": [{
                    "type": "object",
                    "properties": {
                        "kind": { "const": kind },
                        "body": {
                            "type": "object",
                            "properties": members,
                            "required": required,
                            "additionalProperties": false
                        }
                    },
                    "required": ["kind", "body"],
                    "additionalProperties": false
                }]
            }
        },
        "required": ["body"],
        "additionalProperties": false
    })
}

/// Word 4's table is checked both ways: an unlisted optional member stays
/// red, a listed one is admitted, a stale row is red, a listed member that
/// admits null is red, and a row on Thread is refused (E2).
#[test]
fn the_absent_only_table_is_checked_both_ways() {
    let holder = |listed: Value| {
        serde_json::json!({
            "type": "object",
            "properties": {
                "a": { "const": "x" },
                "listed": listed,
                "unlisted": { "const": "z" }
            },
            "required": ["a"],
            "additionalProperties": false
        })
    };
    let check = |listed: Value, rows: &[AbsentOnlyMember]| {
        let planted = holder(listed);
        let document = serde_json::json!({
            "type": "object",
            "properties": { "holder": planted.clone() },
            "required": ["holder"],
            "additionalProperties": false
        });
        let documents = vec![("planted".to_owned(), document)];
        let schema_of = |name: &str| (name == "Planted").then(|| planted.clone());
        let mut violations = Vec::new();
        subset_violations(&documents[0].1, "planted", &mut violations);
        let (admitted, findings) = absent_only_exceptions(&documents, rows, &schema_of);
        violations.retain(|line| !admitted.contains(line));
        violations.extend(findings);
        violations
    };
    let row = |type_name: &'static str, member: &'static str| AbsentOnlyMember {
        document: "rocket.app/1",
        type_name,
        member,
        pointer: "",
        word: 4,
    };

    let violations = check(
        serde_json::json!({ "const": "y" }),
        &[row("Planted", "listed")],
    );
    assert_eq!(
        violations,
        ["planted/properties/holder: member unlisted is not required"],
        "only the unlisted member stays red"
    );

    let violations = check(
        serde_json::json!({ "const": "y" }),
        &[row("Planted", "listed"), row("Planted", "gone")],
    );
    assert!(
        violations
            .iter()
            .any(|line| line.contains("Planted.gone") && line.contains("a stale row")),
        "a stale row is red: {violations:?}"
    );

    let violations = check(
        serde_json::json!({ "oneOf": [{ "const": "y" }, { "type": "null" }] }),
        &[row("Planted", "listed")],
    );
    assert!(
        violations
            .iter()
            .any(|line| line.contains("listed member listed admits null")),
        "a listed member that admits null is red: {violations:?}"
    );

    let violations = check(
        serde_json::json!({ "const": "y" }),
        &[row("Planted", "listed"), row("Thread", "listed")],
    );
    assert!(
        violations
            .iter()
            .any(|line| line.contains("word-4 row Thread.listed") && line.contains("(E2)")),
        "a row on Thread is refused: {violations:?}"
    );
}

/// Word 5 is one row, the VIBE-3682 unit's declined end on the error item
/// (the coordinator's ruling of 23 November 2026), and no row of word 4 is
/// listed again.
#[test]
fn the_word_5_table_is_the_declined_end_alone() {
    assert_eq!(WORD5_MEMBERS.len(), 1, "the decision row's bound");
    let row = WORD5_MEMBERS[0];
    assert_eq!(
        (
            row.document,
            row.type_name,
            row.member,
            row.pointer,
            row.word
        ),
        ("rocket.app/1", "ErrorBody", "declined", "", 5)
    );
    assert!(
        ABSENT_ONLY_MEMBERS
            .iter()
            .all(|old| (old.type_name, old.member) != (row.type_name, row.member)),
        "word 5's row is not a row of word 4"
    );
    assert!(hv_contracts::conversation::rocket_app::word5::WORD5_VALUES.is_empty());
    assert!(hv_contracts::conversation::rocket_app::word5::WORD5_KINDS.is_empty());
}

/// The table is word 4's eleven rows, every one of word 4, and none on Thread.
#[test]
fn the_absent_only_table_is_word_fours_eleven_rows() {
    assert_eq!(ABSENT_ONLY_MEMBERS.len(), 11, "the decision row's bound");
    for row in ABSENT_ONLY_MEMBERS {
        assert_eq!(row.word, 4, "{}.{}", row.type_name, row.member);
        assert_ne!(row.type_name, "Thread", "E2: {}", row.member);
    }
    let mut seen = BTreeSet::new();
    for row in ABSENT_ONLY_MEMBERS {
        assert!(
            seen.insert((row.type_name, row.member)),
            "{}.{} is listed twice",
            row.type_name,
            row.member
        );
    }
}

/// Every closed value set of the rocket.app/1 export as it stood before word 4
/// (the snapshot at the merge base 43e3cc2152, made by integration's
/// enum-snapshot.py), held against the export now: a value the earlier
/// readers do not know is red unless word 4's values list names it, on a
/// value set that is that enum's whole set. A path the snapshot holds must
/// still hold a value set.
/// `rocket exec`'s wire documents. Their result type is also journalled
/// (hv-engine's `EngineRecord::ExecOutcome` holds an `ExecResult`), so a new
/// value of an exec value set is a stored-record change unless the engine can
/// never journal it. Such a value is admitted here only when BOTH hold: the
/// contract values' amendments overlay has an `add` row for exactly that value
/// on that exec list, AND the value stands on [`REFUSAL_LINE_WORDS`], whose
/// entry names the engine test that proves the engine cannot journal it. Any
/// other new exec value takes its own record word and decision row (the
/// coordinator's ruling on rowdstack-4, 22 November 2026).
const EXEC_DOCUMENTS: [&str; 2] = ["exec_line.schema.json", "exec_result.schema.json"];

/// One word of an exec value set that is a refusal line's word only, never
/// stored: printed before any admission is sent, and kept out of every
/// journalled `ExecResult` by the engine test it names.
struct RefusalLineWord {
    /// The contract value list it joins, such as `exec.exit_reasons`.
    list: &'static str,
    /// The word's wire spelling.
    value: &'static str,
    /// The engine test that proves the engine cannot journal it.
    proved_by: &'static str,
}

/// The refusal-line words: a short, named list.
const REFUSAL_LINE_WORDS: &[RefusalLineWord] = &[RefusalLineWord {
    list: "exec.exit_reasons",
    value: "service_unreachable",
    proved_by: "hv-engine tests/exec.rs a_refusal_line_word_is_never_the_exit_reason_of_a_run",
}];

/// The exec value list a set at `pointer` of an exec document holds, if the
/// contract values name one: the exit reason, wherever it sits.
fn exec_value_list(file: &str, pointer: &str) -> Option<&'static str> {
    (EXEC_DOCUMENTS.contains(&file) && pointer.ends_with("/properties/reason/oneOf/0"))
        .then_some("exec.exit_reasons")
}

/// Whether `value` is admitted on the exec set at `file#pointer`: a refusal
/// line word of that set's list, with an amendments `add` row for exactly
/// that value on that list. Never for a document that is not an exec
/// document.
fn exec_value_amended(file: &str, pointer: &str, value: &str) -> bool {
    let Some(list) = exec_value_list(file, pointer) else {
        return false;
    };
    REFUSAL_LINE_WORDS
        .iter()
        .any(|word| word.list == list && word.value == value)
        && contract_values::amendments().iter().any(|amendment| {
            amendment.add == value && amendment.value == list && amendment.member == "values"
        })
}

#[test]
fn an_exec_value_is_admitted_only_as_an_amended_refusal_line_word() {
    let result_reason = "/properties/reason/oneOf/0";
    let line_reason =
        "/properties/payload/oneOf/4/properties/body/properties/result/properties/reason/oneOf/0";
    for (file, pointer) in [
        ("exec_result.schema.json", result_reason),
        ("exec_line.schema.json", line_reason),
    ] {
        assert!(
            exec_value_amended(file, pointer, "service_unreachable"),
            "EXPECTED row (d)'s exit reason admitted in {file}: amended and a refusal-line word"
        );
    }
    assert!(
        !exec_value_amended("exec_result.schema.json", result_reason, "no_such_reason"),
        "EXPECTED an exec value with no amendments row refused"
    );
    assert!(
        !exec_value_amended(
            "exec_result.schema.json",
            result_reason,
            "tool_call_too_large"
        ),
        "EXPECTED an amended exec value that is no refusal-line word refused: it may be journalled"
    );
    assert!(
        !exec_value_amended(
            "exec_result.schema.json",
            "/properties/outcome/properties/delivery",
            "service_unreachable"
        ),
        "EXPECTED a value on another exec set refused: its row names the exit reasons"
    );
    assert!(
        !exec_value_amended("event.schema.json", result_reason, "service_unreachable"),
        "EXPECTED a document that is not an exec document never admitted"
    );
    for word in REFUSAL_LINE_WORDS {
        assert!(
            word.proved_by.starts_with("hv-engine ") && !word.proved_by.contains("PENDING"),
            "OBSERVED {} names no engine test ({}); EXPECTED the test that proves it is never journalled",
            word.value,
            word.proved_by
        );
    }
}

#[test]
fn every_closed_value_set_is_the_earlier_one_or_a_listed_value() {
    let text = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rocket.app/word4/enum-snapshot-43e3cc2152.json"),
    )
    .expect("read the enum snapshot");
    let snapshot: serde_json::Map<String, Value> =
        serde_json::from_str(&text).expect("the snapshot is a JSON object");
    assert!(snapshot.len() > 900, "{}", snapshot.len());
    let documents: std::collections::BTreeMap<String, Value> =
        schema::documents().into_iter().collect();
    let listed_set = |value: &ListedValue| -> BTreeSet<String> {
        listed_type_schema(value.type_name)
            .and_then(|schema| schema.get("enum").cloned())
            .and_then(|values| serde_json::from_value::<Vec<String>>(values).ok())
            .unwrap_or_else(|| panic!("no value set for {}", value.type_name))
            .into_iter()
            .collect()
    };
    let method_set: BTreeSet<String> = MethodName::schema()["enum"]
        .as_array()
        .expect("the method enum lists its names")
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    let mut failures = Vec::new();
    for (key, earlier) in &snapshot {
        let (file, pointer) = key.split_once('#').expect("file#pointer");
        let Some(document) = documents.get(file) else {
            failures.push(format!("{key}: no document {file}"));
            continue;
        };
        let Some(now) = document
            .pointer(pointer)
            .and_then(|node| node.get("enum"))
            .and_then(Value::as_array)
        else {
            failures.push(format!("{key}: the value set is gone"));
            continue;
        };
        let earlier: BTreeSet<&str> = earlier
            .as_array()
            .expect("a value list")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let now_set: BTreeSet<String> = now
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        for value in &now_set {
            if earlier.contains(value.as_str()) {
                continue;
            }
            // Word 8 lists model_declined on ExitReason (d2: a record word, not
            // an exec-only exception).
            let listed = WORD4_VALUES
                .iter()
                .chain(
                    WORD7_VALUES
                        .iter()
                        .filter(|listed| listed.type_name != "ApprovalDecisionWord"),
                )
                .chain(WORD8_VALUES)
                // Word 9 lists throttle_call_failed on ExitReason (VIBE-3832).
                .chain(WORD9_VALUES)
                // Word 12 lists no closed value (VIBE-4048 adds one member).
                .chain(WORD12_VALUES)
                .any(|listed| listed.value == value.as_str() && listed_set(listed) == now_set);
            // A method no record holds needs no record word (integration's
            // ruling of 23 November 2026), and only on a set that is the
            // whole MethodName set: every other new closed value keeps its
            // word.
            let unrecorded = now_set == method_set
                && UNRECORDED_METHODS
                    .iter()
                    .any(|method| method.wire() == value.as_str());
            if !listed && !unrecorded && !exec_value_amended(file, pointer, value) {
                failures.push(format!("{key}: {value} is on no list"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn the_withdrawn_exception_only_allows_withdrawn_at_the_approval_item_body() {
    let planted = planted_item(
        "approval",
        serde_json::json!({
            "decision": { "const": "planted" },
            "withdrawn": { "type": "string", "enum": ["stale_revision", "withdrawn", "generation_ended"] },
            "optional_twin": { "const": "planted" }
        }),
        &["decision"],
    );
    let mut violations = Vec::new();
    subset_violations(&planted, "item", &mut violations);
    assert_eq!(
        violations,
        ["item/properties/body/oneOf/0/properties/body: member optional_twin is not required"]
    );
}

#[test]
fn the_withdrawn_exception_rejects_withdrawn_outside_an_approval_body() {
    let withdrawn = serde_json::json!({
        "withdrawn": { "type": "string", "enum": ["generation_ended"] }
    });
    let mut violations = Vec::new();
    subset_violations(
        &planted_item("message", withdrawn.clone(), &[]),
        "item",
        &mut violations,
    );
    assert_eq!(
        violations,
        ["item/properties/body/oneOf/0/properties/body: member withdrawn is not required"]
    );
    // On the approval alternative itself, beside `kind` and `body`.
    let mut alternative = planted_item("approval", serde_json::json!({}), &[]);
    alternative["properties"]["body"]["oneOf"][0]["properties"]["withdrawn"] =
        withdrawn["withdrawn"].clone();
    let mut violations = Vec::new();
    subset_violations(&alternative, "item", &mut violations);
    assert_eq!(
        violations,
        ["item/properties/body/oneOf/0: member withdrawn is not required"]
    );
    // The initialize result's place does not admit it either.
    let mut initialize = planted_item("approval", withdrawn, &[]);
    initialize["properties"]["body"]["oneOf"][0]["properties"]
        .as_object_mut()
        .expect("properties")
        .remove("kind");
    initialize["properties"]["body"]["oneOf"][0]["properties"]["method"] =
        serde_json::json!({ "const": "initialize" });
    initialize["properties"]["body"]["oneOf"][0]["required"] =
        serde_json::json!(["method", "body"]);
    let mut violations = Vec::new();
    subset_violations(&initialize, "rpc_response", &mut violations);
    assert_eq!(
        violations,
        ["rpc_response/properties/body/oneOf/0/properties/body: member withdrawn is not required"]
    );
}

#[test]
fn an_optional_member_is_absent_never_null() {
    for nullable in [
        serde_json::json!({ "type": ["string", "null"], "enum": ["generation_ended", null] }),
        serde_json::json!({ "oneOf": [{ "type": "string", "enum": ["generation_ended"] }, { "type": "null" }] }),
    ] {
        let planted = planted_item(
            "approval",
            serde_json::json!({ "withdrawn": nullable }),
            &[],
        );
        let mut violations = Vec::new();
        subset_violations(&planted, "item", &mut violations);
        assert!(
            violations.iter().any(|line| line
                == "item/properties/body/oneOf/0/properties/body: optional member withdrawn admits null (absent, never null)"),
            "{violations:?}"
        );
    }
}

#[test]
fn the_export_keeps_withdrawn_optional_and_non_null() {
    let item = ItemBody::schema();
    let approval = item["oneOf"]
        .as_array()
        .expect("item body alternatives")
        .iter()
        .find(|option| option["properties"]["kind"]["const"] == "approval")
        .expect("the approval alternative");
    let body = &approval["properties"]["body"];
    assert!(body["properties"].get("withdrawn").is_some(), "{body}");
    let required = body["required"].as_array().expect("required");
    assert!(
        !required.iter().any(|name| name == "withdrawn"),
        "{required:?}"
    );
    assert!(!admits_null(&body["properties"]["withdrawn"]), "{body}");
}

#[test]
fn the_reason_pattern_keeps_unknown_words_open_and_refuses_malformed_words() {
    let data_schema = ErrorData::schema();
    let reason_schema = &data_schema["properties"]["reason"];
    let mut violations = Vec::new();
    subset_violations(reason_schema, "reason", &mut violations);
    assert!(violations.is_empty(), "{violations:?}");
    for word in [
        "cursor_of_another_thread",
        "a",
        "a0__",
        "future_refusal_word",
    ] {
        assert!(valid(reason_schema, &Value::from(word)), "{word}");
    }
    for word in ["", "A", "0a", "_a", "a-b", "a\n", "aé"] {
        assert!(!valid(reason_schema, &Value::from(word)), "{word:?}");
    }
    assert!(!ERROR_REASONS.contains(&"future_refusal_word"));
    let value = serde_json::json!({
        "reason": "future_refusal_word",
        "generation": null,
        "revision": null,
        "operation_id": null,
    });
    let data: ErrorData = serde_json::from_value(value.clone()).expect("an open Name reader");
    assert_eq!(data.reason.as_str(), "future_refusal_word");
    assert_eq!(serde_json::to_value(data).unwrap(), value);
    assert!(valid(&data_schema, &value));
}

#[test]
fn the_subset_refuses_invalid_registered_reason_schemas() {
    let good = ErrorData::schema()["properties"]["reason"].clone();
    let mut cases = Vec::new();
    for words in [
        serde_json::json!([]),
        serde_json::json!(["word", "word"]),
        serde_json::json!(["Not_a_word"]),
        serde_json::json!([1]),
        serde_json::json!("word"),
    ] {
        let mut bad = good.clone();
        bad["x-hv-registered"] = words;
        cases.push(bad);
    }
    for key in ["pattern", "x-hv-registered"] {
        let mut bad = good.clone();
        bad.as_object_mut().unwrap().remove(key);
        cases.push(bad);
    }
    for (key, value) in [
        ("pattern", serde_json::json!(".*")),
        ("enum", serde_json::json!(["word"])),
        ("x-unknown", serde_json::json!(["word"])),
    ] {
        let mut bad = good.clone();
        bad[key] = value;
        cases.push(bad);
    }
    for bad in cases {
        let mut violations = Vec::new();
        subset_violations(&bad, "reason", &mut violations);
        assert!(!violations.is_empty(), "accepted {bad}");
    }
}

/// `turn_waiting`'s `cause` and `scope` take the registered-word form of the
/// error reason, with the lengths of a name: the registered words are an
/// annotation, the reader stays open to any word of the pattern, and a
/// malformed word is refused by the schema and by the decoder alike. The
/// body's five members are all required and none admits null.
#[test]
fn the_turn_waiting_words_keep_unknown_words_open_and_refuse_malformed_words() {
    use hv_contracts::ports::inference::{CapacityCause, CapacityScope};

    let body_schema = TurnWaiting::schema();
    let mut violations = Vec::new();
    subset_violations(&body_schema, "turn_waiting", &mut violations);
    assert!(violations.is_empty(), "{violations:?}");
    assert_eq!(
        body_schema["required"],
        serde_json::json!(["turn", "cause", "scope", "retry_in_ms", "gives_up_in_ms"])
    );
    let properties = body_schema["properties"].as_object().expect("properties");
    assert_eq!(properties.len(), 5, "{properties:?}");
    for (member, member_schema) in properties {
        assert!(!admits_null(member_schema), "{member} admits null");
    }
    for member in ["retry_in_ms", "gives_up_in_ms"] {
        assert_eq!(
            properties[member],
            serde_json::json!({ "type": "integer", "minimum": 0, "maximum": 4_294_967_295_u64 }),
            "{member}"
        );
    }

    // The registered words: the port's waiting causes and its scope words.
    let cause = &properties["cause"];
    let scope = &properties["scope"];
    assert_eq!(TURN_WAITING_CAUSES, ["pool", "concurrency", "unreachable"]);
    assert_eq!(
        TURN_WAITING_CAUSES,
        [
            CapacityCause::Pool.wire(),
            CapacityCause::Concurrency.wire(),
            TURN_WAITING_UNREACHABLE,
        ]
    );
    for budget in [CapacityCause::Budget, CapacityCause::CommissionBudget] {
        assert!(
            !TURN_WAITING_CAUSES.contains(&budget.wire()),
            "{budget} does not wait"
        );
    }
    assert_eq!(
        cause["x-hv-registered"],
        serde_json::json!(TURN_WAITING_CAUSES)
    );
    assert_eq!(wires::<CapacityScope>(), ["team", "person"]);
    // The scopes: the port's two words, then the model service's own, which
    // is nobody's limit and goes only with the cause `unreachable`.
    assert_eq!(TURN_WAITING_SCOPES, ["team", "person", "service"]);
    assert_eq!(TURN_WAITING_SCOPES[..2], wires::<CapacityScope>()[..]);
    assert_eq!(TURN_WAITING_SCOPE_SERVICE, "service");
    assert_eq!(
        scope["x-hv-registered"],
        serde_json::json!(TURN_WAITING_SCOPES)
    );
    let widest = "w".repeat(64);
    let too_long = "w".repeat(65);
    for (member, word_schema) in [("cause", cause), ("scope", scope)] {
        assert_eq!(word_schema["type"], "string", "{member}");
        assert_eq!(word_schema["pattern"], REASON_PATTERN, "{member}");
        assert_eq!(word_schema["pattern"], REGISTERED_WORD_PATTERN, "{member}");
        assert_eq!(word_schema["minLength"], 1, "{member}");
        assert_eq!(word_schema["maxLength"], 64, "{member}");
        assert!(
            word_schema.get("enum").is_none(),
            "{member} is a closed enum"
        );
        let words = word_schema["x-hv-registered"].as_array().expect("words");
        // The generated Swift reader keeps `unknown` for a word it does not
        // know, so that word is never registered.
        assert!(
            !words.iter().any(|word| word == "unknown"),
            "{member} registers `unknown`"
        );
        for word in words {
            assert!(valid(word_schema, word), "{member} {word}");
        }
        for word in ["a", "a0__", "provider_window", widest.as_str()] {
            assert!(valid(word_schema, &Value::from(word)), "{member} {word}");
        }
        for word in ["", "A", "0a", "_a", "a-b", "a\n", "aé", too_long.as_str()] {
            assert!(!valid(word_schema, &Value::from(word)), "{member} {word:?}");
        }
    }

    // The whole frame: the fixture validates, and what the decoder refuses
    // the schema refuses.
    let notification = document("rpc_notification");
    let (_, message) = common::fixtures()
        .into_iter()
        .find(|(name, _)| name == "notification turn_waiting #16")
        .expect("the turn_waiting fixture");
    let frame = serde_json::to_value(&message).expect("value");
    assert!(valid(&notification, &frame));
    let body = "/params/payload/body";
    let mut mutations: Vec<(String, Value)> = Vec::new();
    for member in ["turn", "cause", "scope", "retry_in_ms", "gives_up_in_ms"] {
        mutations.push((format!("{body}/{member}"), Value::Null));
    }
    for member in ["cause", "scope"] {
        for word in ["Pool", "pool-wide", ""] {
            mutations.push((format!("{body}/{member}"), Value::from(word)));
        }
        mutations.push((format!("{body}/{member}"), Value::from("w".repeat(65))));
    }
    for member in ["retry_in_ms", "gives_up_in_ms"] {
        mutations.push((format!("{body}/{member}"), Value::from(4_294_967_296_u64)));
        mutations.push((format!("{body}/{member}"), Value::from(-1)));
        mutations.push((format!("{body}/{member}"), Value::from("4000")));
    }
    for (pointer, replacement) in mutations {
        let mut mutated = frame.clone();
        *mutated.pointer_mut(&pointer).expect("pointer") = replacement.clone();
        assert!(
            !valid(&notification, &mutated),
            "{pointer} = {replacement} accepted"
        );
        let bytes = serde_json::to_vec(&mutated).expect("bytes");
        assert!(
            codec::decode(&bytes, common::BODY_MAX).is_err(),
            "{pointer} = {replacement} decoded"
        );
    }
    for member in ["turn", "cause", "scope", "retry_in_ms", "gives_up_in_ms"] {
        let mut missing = frame.clone();
        missing
            .pointer_mut(body)
            .and_then(Value::as_object_mut)
            .expect("body")
            .remove(member);
        assert!(!valid(&notification, &missing), "{member} missing accepted");
        let bytes = serde_json::to_vec(&missing).expect("bytes");
        assert!(
            codec::decode(&bytes, common::BODY_MAX).is_err(),
            "{member} missing decoded"
        );
    }
    let mut extra = frame.clone();
    extra["params"]["payload"]["body"]["tries"] = Value::from(3);
    assert!(!valid(&notification, &extra), "a count of tries accepted");
    let bytes = serde_json::to_vec(&extra).expect("bytes");
    assert!(
        codec::decode(&bytes, common::BODY_MAX).is_err(),
        "a count of tries decoded"
    );
    // An unregistered, well-formed word passes both.
    let mut open = frame;
    open["params"]["payload"]["body"]["cause"] = Value::from("provider_window");
    open["params"]["payload"]["body"]["scope"] = Value::from("workspace");
    assert!(valid(&notification, &open));
    let bytes = serde_json::to_vec(&open).expect("bytes");
    assert!(codec::decode(&bytes, common::BODY_MAX).is_ok());
}

fn wire_enum_agrees<E>()
where
    E: WireEnum + WireSchema + Serialize + DeserializeOwned + Debug,
{
    let mut seen = BTreeSet::new();
    for variant in E::ALL {
        let wire = variant.wire();
        assert!(seen.insert(wire), "{wire} spelled twice");
        assert_eq!(
            serde_json::to_value(variant).expect("encode"),
            Value::from(wire)
        );
        let back: E = serde_json::from_value(Value::from(wire)).expect("decode");
        assert_eq!(back, *variant);
        assert_eq!(E::from_wire(wire), Some(*variant));
    }
    let names: Vec<Value> = E::ALL.iter().map(|v| Value::from(v.wire())).collect();
    assert_eq!(E::schema()["enum"], Value::Array(names));
    assert!(serde_json::from_value::<E>(Value::from("no_such_variant")).is_err());
}

/// `MethodName` is the one wire enum whose schema does not list every
/// variant. The fifteen Work port methods are bound on the session socket
/// but belong to the hv-node Work contract and leave the `rocket.app/1` export
/// (integration's P3 refinement, 14 November 2026: only the opaque port
/// methods leave; `work/result` stays. Twelve then; the two execution
/// hand-over methods joined them on 16 November 2026, VIBE-3192, and the
/// offer of a verification on 17 November 2026, VIBE-3404). Serde
/// still round-trips all of them; the exported enum is `ALL` minus
/// `is_work_port_method`, and the fifteen are asserted absent by name.
fn method_name_agrees() {
    const WORK_PORT_METHODS: [&str; 15] = [
        "work/propose",
        "work/admit",
        "work/submit",
        "work/lookup",
        "work/commission_view",
        "work/control",
        "work/status",
        "work/verdict",
        "work/offer_verification",
        "work/record_disposition",
        "work/record_inference",
        "work/begin_run_attempt",
        "work/execution_claim",
        "work/execution_report",
        "workspace/enroll",
    ];
    let mut seen = BTreeSet::new();
    for variant in MethodName::ALL {
        let wire = variant.wire();
        assert!(seen.insert(wire), "{wire} spelled twice");
        assert_eq!(
            serde_json::to_value(variant).expect("encode"),
            Value::from(wire)
        );
        let back: MethodName = serde_json::from_value(Value::from(wire)).expect("decode");
        assert_eq!(back, *variant);
        assert_eq!(MethodName::from_wire(wire), Some(*variant));
    }
    assert_eq!(
        MethodName::ALL.len(),
        60,
        "45 rocket.app/1 methods (37 client + 7 server + 1 notification) + 15 Work port methods"
    );
    let exported: Vec<Value> = MethodName::ALL
        .iter()
        .filter(|method| !method.is_work_port_method())
        .map(|method| Value::from(method.wire()))
        .collect();
    assert_eq!(exported.len(), 45);
    let listed = MethodName::schema()["enum"]
        .as_array()
        .cloned()
        .expect("the method enum lists its names");
    assert_eq!(listed, exported);
    for wire in WORK_PORT_METHODS {
        let method = MethodName::from_wire(wire).unwrap_or_else(|| panic!("{wire} is bound"));
        assert!(method.is_work_port_method(), "{wire} is a Work port method");
        assert!(
            !listed.contains(&Value::from(wire)),
            "{wire} must not be in the exported rocket.app/1 method enum"
        );
    }
    assert_eq!(
        MethodName::ALL
            .iter()
            .filter(|method| method.is_work_port_method())
            .count(),
        WORK_PORT_METHODS.len()
    );
    assert!(
        listed.contains(&Value::from("work/result")),
        "work/result stays exported"
    );
    assert!(serde_json::from_value::<MethodName>(Value::from("no_such_variant")).is_err());
}

#[test]
fn every_wire_enum_agrees_with_serde_and_its_schema() {
    wire_enum_agrees::<Engine>();
    wire_enum_agrees::<RequestClass>();
    wire_enum_agrees::<ReasoningForm>();
    wire_enum_agrees::<RiskFlag>();
    wire_enum_agrees::<ItemStatus>();
    wire_enum_agrees::<ItemKind>();
    wire_enum_agrees::<MessageRole>();
    wire_enum_agrees::<ApprovalKind>();
    wire_enum_agrees::<ApprovalDecision>();
    wire_enum_agrees::<TurnState>();
    wire_enum_agrees::<Execution>();
    wire_enum_agrees::<Validation>();
    wire_enum_agrees::<Durability>();
    wire_enum_agrees::<Delivery>();
    wire_enum_agrees::<Effects>();
    wire_enum_agrees::<WithdrawalReason>();
    method_name_agrees();
    wire_enum_agrees::<McpCallOutcome>();
    wire_enum_agrees::<AttemptOwner>();
    wire_enum_agrees::<BodyKind>();
    wire_enum_agrees::<PagePart>();
    wire_enum_agrees::<InputOwnership>();
    wire_enum_agrees::<OwnershipTransition>();
    wire_enum_agrees::<InboxDisposition>();
    wire_enum_agrees::<CancelReason>();
    wire_enum_agrees::<CloseMode>();
    wire_enum_agrees::<BackgroundOwnerState>();
    wire_enum_agrees::<DecisionKind>();
    wire_enum_agrees::<OptionRole>();
    wire_enum_agrees::<ResultDecision>();
    wire_enum_agrees::<PageDirection>();
    wire_enum_agrees::<BranchScope>();
    wire_enum_agrees::<ConsequenceClass>();
    wire_enum_agrees::<Isolation>();
    wire_enum_agrees::<StageState>();
    wire_enum_agrees::<CheckpointReason>();
    wire_enum_agrees::<CompactionReason>();
    wire_enum_agrees::<ContextEditOp>();
    wire_enum_agrees::<ContextEditor>();
    wire_enum_agrees::<OmissionReason>();
    wire_enum_agrees::<ArtifactState>();
    wire_enum_agrees::<WorkflowRunState>();
    wire_enum_agrees::<UsageView>();
    wire_enum_agrees::<Coverage>();
    wire_enum_agrees::<DiscoveryEmptyReason>();
    wire_enum_agrees::<ExitReason>();
    wire_enum_agrees::<HeadlessHandling>();
    wire_enum_agrees::<Role>();
    wire_enum_agrees::<ConformanceLeg>();
}

fn wires<E: WireEnum>() -> Vec<&'static str> {
    E::ALL.iter().map(|variant| variant.wire()).collect()
}

/// The contract enums are the settings registry's contract values, verbatim
/// (`docs/contracts/rocket/settings-registry.json` at bw-tools `3f5742997d`).
#[test]
fn contract_enums_are_the_registry_values() {
    assert_eq!(
        wires::<RequestClass>(),
        [
            "main",
            "subagent",
            "workflow",
            "command",
            "compaction",
            "classifier",
            "memory",
            "title",
            "summary",
            "side_question",
            "suggestion",
            "recap",
            "webfetch",
            "probe",
            "profile"
        ]
    );
    assert_eq!(
        wires::<Execution>(),
        ["completed", "failed", "cancelled", "interrupted"]
    );
    assert_eq!(
        wires::<Validation>(),
        ["passed", "failed", "blocked", "not_required"]
    );
    assert_eq!(wires::<Durability>(), ["durable", "degraded", "failed"]);
    assert_eq!(wires::<Delivery>(), ["complete", "partial", "failed"]);
    assert_eq!(wires::<Effects>(), ["settled", "unresolved"]);
    assert_eq!(wires::<ReasoningForm>(), ["readable", "summary", "opaque"]);
    assert_eq!(
        wires::<Engine>(),
        ["native", "claude-code", "codex", "acp", "pty"]
    );
}

// A small validator for the subset, after lanes2 `validator.rs`, without
// `$ref` or `allOf` (every document is self-contained).

fn validate(schema: &Value, instance: &Value, path: &str, errors: &mut Vec<String>) {
    let Some(map) = schema.as_object() else {
        errors.push(format!("{path}: schema is not an object"));
        return;
    };
    if let Some(expected) = map.get("type").and_then(Value::as_str) {
        let matches = match expected {
            "object" => instance.is_object(),
            "array" => instance.is_array(),
            "string" => instance.is_string(),
            "boolean" => instance.is_boolean(),
            "null" => instance.is_null(),
            "integer" => instance.is_u64() || instance.is_i64(),
            _ => false,
        };
        if !matches {
            errors.push(format!("{path}: expected {expected}"));
            return;
        }
    }
    if let Some(constant) = map.get("const")
        && constant != instance
    {
        errors.push(format!("{path}: expected constant {constant}"));
    }
    if let Some(Value::Array(options)) = map.get("enum")
        && !options.contains(instance)
    {
        errors.push(format!("{path}: {instance} is not enumerated"));
    }
    if let Some(text) = instance.as_str() {
        check_string(map, text, path, errors);
    }
    if let Some(number) = integer(instance) {
        if let Some(minimum) = map.get("minimum").and_then(integer)
            && number < minimum
        {
            errors.push(format!("{path}: {number} is below {minimum}"));
        }
        if let Some(maximum) = map.get("maximum").and_then(integer)
            && number > maximum
        {
            errors.push(format!("{path}: {number} is above {maximum}"));
        }
    }
    if let Some(items) = instance.as_array() {
        if let Some(max) = map.get("maxItems").and_then(Value::as_u64)
            && items.len() as u64 > max
        {
            errors.push(format!("{path}: more than {max} items"));
        }
        if let Some(item_schema) = map.get("items") {
            for (index, item) in items.iter().enumerate() {
                validate(item_schema, item, &format!("{path}/{index}"), errors);
            }
        }
    }
    if let Some(object) = instance.as_object() {
        let properties = map.get("properties").and_then(Value::as_object);
        if let Some(Value::Array(names)) = map.get("required") {
            for name in names.iter().filter_map(Value::as_str) {
                if !object.contains_key(name) {
                    errors.push(format!("{path}: missing required {name}"));
                }
            }
        }
        for (key, value) in object {
            match properties.and_then(|props| props.get(key)) {
                Some(sub) => validate(sub, value, &format!("{path}/{key}"), errors),
                None if map.get("additionalProperties") == Some(&Value::Bool(false)) => {
                    errors.push(format!("{path}: unknown property {key}"));
                }
                None => {}
            }
        }
    }
    if let Some(Value::Array(options)) = map.get("oneOf") {
        let matching = options
            .iter()
            .filter(|option| valid(option, instance))
            .count();
        if matching != 1 {
            errors.push(format!("{path}: matches {matching} oneOf alternatives"));
        }
    }
}

fn valid(schema: &Value, instance: &Value) -> bool {
    let mut errors = Vec::new();
    validate(schema, instance, "", &mut errors);
    errors.is_empty()
}

fn integer(value: &Value) -> Option<i128> {
    value
        .as_u64()
        .map(i128::from)
        .or_else(|| value.as_i64().map(i128::from))
}

fn check_string(
    map: &serde_json::Map<String, Value>,
    text: &str,
    path: &str,
    errors: &mut Vec<String>,
) {
    if let Some(pattern) = map.get("pattern") {
        if pattern.as_str() != Some(REASON_PATTERN) {
            errors.push(format!("{path}: unsupported pattern {pattern}"));
        } else if !is_reason_word(text) {
            errors.push(format!("{path}: outside its pattern"));
        }
    }
    let chars = text.chars().count() as u64;
    if let Some(min) = map.get("minLength").and_then(Value::as_u64)
        && chars < min
    {
        errors.push(format!("{path}: shorter than {min}"));
    }
    if let Some(max) = map.get("maxLength").and_then(Value::as_u64)
        && chars > max
    {
        errors.push(format!("{path}: longer than {max}"));
    }
    if let Some(max) = map.get("x-lanes-max-bytes").and_then(Value::as_u64)
        && text.len() as u64 > max
    {
        errors.push(format!("{path}: more than {max} bytes"));
    }
    let accepted = match map.get("x-lanes-alphabet").and_then(Value::as_str) {
        None => true,
        Some("token") => text.bytes().all(is_token_byte),
        Some("text") => text.chars().all(is_text_char),
        Some("payload-digest") => is_payload_digest(text),
        Some(_) => false,
    };
    if !accepted {
        errors.push(format!("{path}: outside its alphabet"));
    }
}

/// The `const` members of a tagged alternative, as `name=value` pairs.
fn tag_of(option: &Value) -> Option<String> {
    let properties = option.get("properties")?.as_object()?;
    let pairs: Vec<String> = properties
        .iter()
        .filter_map(|(name, sub)| Some(format!("{name}={}", sub.get("const")?.as_str()?)))
        .collect();
    (!pairs.is_empty()).then(|| pairs.join(","))
}

/// The identity of a tagged union: its alternatives' tags.
fn union_of(options: &[Value]) -> Option<String> {
    let tags: Option<Vec<String>> = options.iter().map(tag_of).collect();
    tags.map(|tags| tags.join("|"))
}

/// Every tagged alternative `instance` takes, recorded as `union#tag`.
fn cover(schema: &Value, instance: &Value, out: &mut BTreeSet<String>) {
    if let Some(options) = schema.get("oneOf").and_then(Value::as_array)
        && let Some(option) = options.iter().find(|option| valid(option, instance))
    {
        if let (Some(union), Some(tag)) = (union_of(options), tag_of(option)) {
            out.insert(format!("{union}#{tag}"));
        }
        cover(option, instance, out);
    }
    if let (Some(properties), Some(object)) = (
        schema.get("properties").and_then(Value::as_object),
        instance.as_object(),
    ) {
        for (key, value) in object {
            if let Some(sub) = properties.get(key) {
                cover(sub, value, out);
            }
        }
    }
    if let (Some(items), Some(array)) = (schema.get("items"), instance.as_array()) {
        for item in array {
            cover(items, item, out);
        }
    }
}

/// Every tagged alternative of every union in `schema`.
fn alternatives(schema: &Value, out: &mut BTreeSet<String>) {
    match schema {
        Value::Object(map) => {
            if let Some(options) = map.get("oneOf").and_then(Value::as_array)
                && let Some(union) = union_of(options)
            {
                for option in options {
                    if let Some(tag) = tag_of(option) {
                        out.insert(format!("{union}#{tag}"));
                    }
                }
            }
            for value in map.values() {
                alternatives(value, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                alternatives(item, out);
            }
        }
        _ => {}
    }
}

fn document(name: &str) -> Value {
    schema::schema_by_name(name).unwrap_or_else(|| panic!("no document {name}"))
}

/// Items that carry word 4's absent-only members, with every new tagged
/// alternative among them (the result card's `recorded` kinds, the
/// instruction states, the tool's origins), so the coverage and validation
/// tests read them like every other item.
/// Word 7's items (VIBE-3724 and VIBE-3726): a tool for each way a call is
/// admitted, with its target and a floor refusal, an assistant message naming
/// its part, an item carrying its stretch summary, and an explainer.
fn word7_items() -> Vec<Item> {
    let mut items = Vec::new();
    let ItemBody::Tool(tool) = common::tool() else {
        panic!("the tool fixture is a tool body")
    };
    for (n, admitted_by, operation) in [
        (
            971,
            serde_json::json!({"kind": "asked", "body": {}}),
            "edit",
        ),
        (
            972,
            serde_json::json!({"kind": "rule", "body": {"rule": "workspace-reads"}}),
            "command",
        ),
        (
            973,
            serde_json::json!({"kind": "grant", "body": {"scope": "all_tools_but_shell"}}),
            "fetch",
        ),
        // Word 10: a call the session's standing /lfg admitted (AdmittedBy lfg).
        (990, serde_json::json!({"kind": "lfg", "body": {}}), "edit"),
    ] {
        let mut value = serde_json::to_value(&tool).expect("encode the tool body");
        value["admitted_by"] = admitted_by;
        value["operation"] = serde_json::json!(operation);
        value["target"] = serde_json::json!({"path": "src/main.rs", "host": null});
        value["refusal"] =
            serde_json::json!({"kind": "protected_read", "pattern": "$HYPER_HOME/keys"});
        let body: ToolBody = serde_json::from_value(value).expect("a word-7 tool body");
        items.push(common::item(n, ItemStatus::Completed, ItemBody::Tool(body)));
    }
    let ItemBody::Message(message) = common::message(MessageRole::Assistant, Some("done")) else {
        panic!("the message fixture is a message body")
    };
    let mut value = serde_json::to_value(&message).expect("encode the message body");
    value["part"] = serde_json::json!("answer");
    let body: MessageBody = serde_json::from_value(value).expect("a word-7 message body");
    let mut item = common::item(974, ItemStatus::Completed, ItemBody::Message(body));
    let mut value = serde_json::to_value(&item).expect("encode the item");
    value["stretch_summary"] = serde_json::json!({
        "text": "read the settings and ran the tests",
        "first_item": value["id"].clone(),
        "summary_call": serde_json::to_value(common::op(1)).expect("an operation id"),
    });
    item = serde_json::from_value(value).expect("a word-7 item");
    items.push(item);
    let mut value = serde_json::to_value(common::item(975, ItemStatus::Completed, common::tool()))
        .expect("item");
    value["body"] = serde_json::json!({"kind": "explainer", "body": {
        "title": "How the cache works",
        "markup": "<p>The <b>cache</b> keeps the last read.</p>",
        "text_fallback": "The cache keeps the last read.",
        "height_max": 400
    }});
    items.push(serde_json::from_value(value).expect("an explainer item"));
    items
}

fn word4_items() -> Vec<Item> {
    let digest = |nibble: char| format!("sha256:{}", nibble.to_string().repeat(64));
    let mut items = Vec::new();
    let ItemBody::Tool(tool) = common::tool() else {
        panic!("the tool fixture is a tool body")
    };
    for (n, origin, operation) in [
        (
            901,
            serde_json::json!({"kind": "package",
                               "body": {"package": "dev.hypervibe.review", "generation": digest('e')}}),
            "read",
        ),
        (
            902,
            serde_json::json!({"kind": "built_in", "body": {}}),
            "search",
        ),
    ] {
        let mut value = serde_json::to_value(&tool).expect("encode the tool body");
        value["origin"] = origin;
        value["operation"] = serde_json::json!(operation);
        let body: ToolBody = serde_json::from_value(value).expect("a word-4 tool body");
        items.push(common::item(n, ItemStatus::Completed, ItemBody::Tool(body)));
    }
    let ItemBody::Message(message) = common::message(MessageRole::You, Some("see the file")) else {
        panic!("the message fixture is a message body")
    };
    let mut value = serde_json::to_value(&message).expect("encode the message body");
    value["attachments"] = serde_json::json!([{
        "id": "up-1",
        "name": "u-0001.png",
        "media_type": "image/png",
        "bytes": 43,
        "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    }]);
    let body: MessageBody = serde_json::from_value(value).expect("a word-4 message body");
    items.push(common::item(
        903,
        ItemStatus::Completed,
        ItemBody::Message(body),
    ));
    let ItemBody::Result(card) = common::result_card(6, None) else {
        panic!("the result fixture is a result card")
    };
    let instructions = serde_json::json!({
        "composed": digest('a'),
        "sources": [
            {"source": "personal", "name": "personal",
             "state": {"kind": "applied", "body": {"digest": digest('b'), "revision": 3}}},
            {"source": "folder", "name": "AGENTS.md",
             "state": {"kind": "not_applied", "body": {"reason": "no_yes"}}},
            {"source": "package", "name": "pkg-review",
             "state": {"kind": "off", "body": {}}},
            {"source": "folder", "name": "docs/AGENTS.md",
             "state": {"kind": "none", "body": {}}}
        ]
    });
    for (n, recorded) in [
        (904, serde_json::json!({"kind": "accepted", "body": {}})),
        (
            905,
            serde_json::json!({"kind": "rejected", "body": {"category": "incorrect"}}),
        ),
        (
            906,
            serde_json::json!({"kind": "rejected_with_revision",
                               "body": {"category": "needs_revision", "revision": "commission-8"}}),
        ),
        (
            907,
            serde_json::json!({"kind": "refused", "body": {"code": "already_decided"}}),
        ),
        (908, serde_json::json!({"kind": "no_decision", "body": {}})),
    ] {
        let mut value = serde_json::to_value(&card).expect("encode the result card");
        value["recorded"] = recorded;
        value["result"]["commission"] = serde_json::json!("commission-7");
        value["result"]["task"] = serde_json::json!("task-3");
        value["result"]["instructions"] = instructions.clone();
        value["result"]["elapsed_ms"] = serde_json::json!(91_000);
        value["result"]["cost"] =
            serde_json::json!({"kind": "unknown", "body": {"reason": "usage_not_reported"}});
        let body: ResultCard = serde_json::from_value(value).expect("a word-4 result card");
        items.push(common::item(
            n,
            ItemStatus::Completed,
            ItemBody::Result(body),
        ));
    }
    items
}

/// Items that carry word 6's absent-only members, with every tagged
/// alternative of the tool's `refused_by` among them, so the coverage and
/// validation tests read them like every other item.
fn word6_items() -> Vec<Item> {
    use serde_json::json;
    let mention = |n: u32| {
        json!({"provider": "linear", "kind": "context", "id": format!("doc-{n}"),
               "revision": format!("rev-{n}"), "label": format!("Design note {n}")})
    };
    let mut items = Vec::new();
    let ItemBody::Tool(tool) = common::tool() else {
        panic!("the tool fixture is a tool body")
    };
    for (n, refused_by) in [
        (
            921,
            json!({"kind": "protected_floor", "body": {"pattern": "~/.ssh/**"}}),
        ),
        (
            922,
            json!({"kind": "rule",
                   "body": {"id": "no-network", "effect": "deny"}}),
        ),
        (923, json!({"kind": "grant", "body": {"request": "req-1"}})),
        (
            924,
            json!({"kind": "grant_expired",
                   "body": {"request": "req-2", "expires_at_unix_ms": 1000}}),
        ),
        (925, json!({"kind": "mode", "body": {"mode": "default"}})),
        (
            926,
            json!({"kind": "trust", "body": {"trust": "untrusted"}}),
        ),
        (
            927,
            json!({"kind": "hook", "body": {"id": "hook-1", "class": "security"}}),
        ),
        (928, json!({"kind": "sandbox", "body": {}})),
        (929, json!({"kind": "opaque", "body": {}})),
        (
            930,
            json!({"kind": "approval", "body": {"request": "req-3", "answered_via": "phone"}}),
        ),
        (931, json!({"kind": "expiry", "body": {"request": "req-4"}})),
    ] {
        let mut value = serde_json::to_value(&tool).expect("encode the tool body");
        value["refused_by"] = refused_by;
        value["mention"] = mention(n);
        let body: ToolBody = serde_json::from_value(value).expect("a word-6 tool body");
        items.push(common::item(n, ItemStatus::Completed, ItemBody::Tool(body)));
    }
    let ItemBody::Approval(approval) = common::approval(None) else {
        panic!("the approval fixture is an approval body")
    };
    let mut value = serde_json::to_value(&approval).expect("encode the approval body");
    value["summary_cut"] = json!(false);
    value["answered_via"] = json!("phone");
    let body: ApprovalBody = serde_json::from_value(value).expect("a word-6 approval body");
    items.push(common::item(
        932,
        ItemStatus::Completed,
        ItemBody::Approval(body),
    ));
    let ItemBody::Error(error) = common::error_item() else {
        panic!("the error fixture is an error body")
    };
    let mut value = serde_json::to_value(&error).expect("encode the error body");
    value["code"] = json!("budget_refused");
    value["detail"] = json!("daily_team");
    let body: ErrorBody = serde_json::from_value(value).expect("a word-6 error body");
    items.push(common::item(
        933,
        ItemStatus::Completed,
        ItemBody::Error(body),
    ));
    let ItemBody::Artifact(artifact) = common::artifact() else {
        panic!("the artifact fixture is an artifact body")
    };
    let mut value = serde_json::to_value(&artifact).expect("encode the artifact body");
    value["title"] = json!("Select timings, before and after");
    value["mention"] = mention(934);
    let body: ArtifactBody = serde_json::from_value(value).expect("a word-6 artifact body");
    items.push(common::item(
        934,
        ItemStatus::Completed,
        ItemBody::Artifact(body),
    ));
    items
}

/// Every fixture value with the document it must validate against.
fn instances() -> Vec<(String, &'static str, Value)> {
    let mut out = Vec::new();
    for (name, message) in common::fixtures() {
        let document = match &message {
            Message::Request(_) => "rpc_request",
            Message::Response(_) => "rpc_response",
            Message::Error(_) => "rpc_error",
            Message::Notification(notification) => {
                let event = serde_json::to_value(&notification.params).expect("event");
                out.push((format!("{name} params"), "event", event));
                "rpc_notification"
            }
        };
        out.push((
            name,
            document,
            serde_json::to_value(&message).expect("value"),
        ));
    }
    for item in common::items_every_kind() {
        out.push((
            format!("item {}", item.id),
            "item",
            serde_json::to_value(&item).expect("item"),
        ));
    }
    for item in word4_items() {
        out.push((
            format!("item {} (word 4)", item.id),
            "item",
            serde_json::to_value(&item).expect("item"),
        ));
    }
    for item in word6_items() {
        out.push((
            format!("item {} (word 6)", item.id),
            "item",
            serde_json::to_value(&item).expect("item"),
        ));
    }
    for item in word7_items() {
        out.push((
            format!("item {} (word 7)", item.id),
            "item",
            serde_json::to_value(&item).expect("item"),
        ));
    }
    for thread in [
        common::thread(),
        common::bare_thread(),
        common::forked_thread(),
    ] {
        out.push((
            "thread".to_owned(),
            "thread",
            serde_json::to_value(thread).expect("thread"),
        ));
    }
    for turn in [
        common::turn_running(),
        common::turn_completed(),
        common::turn_interrupted(),
    ] {
        out.push((
            "turn".to_owned(),
            "turn",
            serde_json::to_value(&turn).expect("turn"),
        ));
        if let Some(outcome) = &turn.outcome {
            out.push((
                "turn outcome".to_owned(),
                "turn_outcome",
                serde_json::to_value(outcome).expect("outcome"),
            ));
        }
    }
    // Result cards whose cost is not settled yet (`pending`) or was not
    // measured (`unknown`): never zero.
    for (word, cost) in [
        ("pending", ResultCost::Pending {}),
        ("unknown", ResultCost::Unknown { reason: None }),
    ] {
        let mut request = common::server_requests().remove(5);
        if let ServerRequestPayload::Result(card) = &mut request.payload {
            card.cost = cost;
        }
        out.push((
            format!("server request with a {word} cost"),
            "server_request",
            serde_json::to_value(&request).expect("request"),
        ));
    }
    for request in common::server_requests() {
        out.push((
            format!("server request {}", request.request),
            "server_request",
            serde_json::to_value(&request).expect("request"),
        ));
    }
    for body in [
        AnswerBody::Approval(ApprovalDecision::Edit),
        AnswerBody::Input {
            choice: None,
            text: Some(common::short("the codex pool")),
        },
        AnswerBody::Result(ResultAnswer::Reject {
            reason: hv_contracts::eval::RejectReason {
                category: hv_contracts::eval::RejectCategory::Incorrect,
                text: Some(common::short("the select suite fails on the 7-day window")),
            },
        }),
    ] {
        let answer = common::answer(1, body);
        out.push((
            "answer".to_owned(),
            "answer",
            serde_json::to_value(answer).expect("answer"),
        ));
    }
    let identity = DecisionIdentity::of_request(&common::server_requests().remove(0));
    for reason in WithdrawalReason::ALL {
        let withdrawal = if *reason == WithdrawalReason::Superseded {
            Withdrawal::superseded(&identity, common::op(0x40))
        } else {
            Withdrawal::new(&identity, *reason)
        }
        .expect("withdrawal");
        out.push((
            format!("withdrawal {reason}"),
            "withdrawal",
            serde_json::to_value(withdrawal).expect("withdrawal"),
        ));
    }
    out.push((
        "decision identity".to_owned(),
        "decision_identity",
        serde_json::to_value(&identity).expect("identity"),
    ));
    for view in [common::queued_view(), common::absorbed_view()] {
        out.push((
            format!("input disposition {}", view.disposition),
            "input_disposition",
            serde_json::to_value(view).expect("view"),
        ));
    }
    for state in BackgroundOwnerState::ALL {
        out.push((
            format!("agent card {state}"),
            "agent_card",
            serde_json::to_value(common::agent_card(*state)).expect("card"),
        ));
    }
    out.push((
        "workflow stage".to_owned(),
        "workflow_stage",
        serde_json::to_value(common::workflow_stage_body()).expect("stage"),
    ));
    out.push((
        "plan".to_owned(),
        "plan",
        serde_json::to_value(common::plan_body()).expect("plan"),
    ));
    out.push((
        "presentation".to_owned(),
        "presentation",
        serde_json::to_value(presentation()).expect("presentation"),
    ));
    out.push((
        "workflow run".to_owned(),
        "workflow_run",
        serde_json::to_value(common::workflow_run_view()).expect("run"),
    ));
    for entry in common::model_entries() {
        out.push((
            format!("model entry {}", entry.display),
            "model_entry",
            serde_json::to_value(entry).expect("entry"),
        ));
    }
    out.push((
        "model capabilities".to_owned(),
        "model_capabilities",
        serde_json::to_value(common::model_capabilities()).expect("capabilities"),
    ));
    out.push((
        "usage report".to_owned(),
        "usage_report",
        serde_json::to_value(common::usage_report()).expect("report"),
    ));
    for line in common::exec_lines() {
        out.push((
            format!("exec line {}", line.seq),
            "exec_line",
            serde_json::to_value(&line).expect("line"),
        ));
    }
    out.push((
        "exec result".to_owned(),
        "exec_result",
        serde_json::to_value(common::exec_result()).expect("result"),
    ));
    out.push((
        "conformance expectation".to_owned(),
        "conformance_expectation",
        serde_json::to_value(expectation_sample()).expect("expectation"),
    ));
    out
}

/// A small conformance expectation: the approval item of the fixtures.
fn expectation_sample() -> Expectation {
    let item = common::items_every_kind().remove(7);
    Expectation {
        stream: common::name("sample"),
        client_render_cases: BoundedVec::empty(),
        claims: BoundedVec::new(vec![ConformanceLeg::C3]).expect("claims"),
        items: BoundedVec::new(vec![ItemExpectation {
            item: item.id.clone(),
            kind: item.body.kind(),
            status: item.status,
            status_role: Some(Role::StatusApproval),
            status_role_absent: None,
            must_show: common::labels(&["cargo test"]),
            must_hide: BoundedVec::empty(),
            collapsed_by_default: false,
            actions: item.actions.clone(),
            risk_flags: BoundedVec::new(vec![RiskFlag::Network]).expect("flags"),
        }])
        .expect("items"),
        hidden_text: BoundedVec::empty(),
        gaps: BoundedVec::empty(),
        final_turn_state: TurnState::AwaitingApproval,
        status_row: Some(StatusRowExpectation {
            must_show: common::labels(&["needs approval"]),
            must_hide: BoundedVec::empty(),
            role: Some(Role::StatusApproval),
            role_absent: None,
        }),
    }
}

#[test]
fn every_fixture_validates_against_its_document() {
    let mut failures = Vec::new();
    for (name, document_name, instance) in instances() {
        let mut errors = Vec::new();
        validate(&document(document_name), &instance, "", &mut errors);
        if !errors.is_empty() {
            failures.push(format!(
                "{name} against {document_name}: {}",
                errors.join("; ")
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn fixtures_cover_every_tagged_alternative_of_every_document() {
    let mut expected = BTreeSet::new();
    for (_, document) in schema::documents() {
        alternatives(&document, &mut expected);
    }
    let mut covered = BTreeSet::new();
    for (_, document_name, instance) in instances() {
        cover(&document(document_name), &instance, &mut covered);
    }
    let missing: Vec<&String> = expected.difference(&covered).collect();
    assert!(missing.is_empty(), "no fixture takes: {missing:#?}");
    // The request document is one alternative per method, the response
    // result one per method, and the item body one per kind.
    assert!(expected.len() > 60, "{}", expected.len());
}

#[test]
fn the_validator_refuses_what_the_decoder_refuses() {
    let request = document("rpc_request");
    let initialize = serde_json::to_value(common::requests().remove(0).1).expect("value");
    assert!(valid(&request, &initialize));
    let mutations: [(&str, Value); 6] = [
        ("/jsonrpc", Value::from("1.0")),
        ("/method", Value::from("thread/start")),
        ("/params/body/client", Value::from("c".repeat(65))),
        ("/params/body/client", Value::from("has space")),
        ("/params/body/version", Value::from(-1)),
        ("/params/body/capabilities", Value::from(vec!["x"; 65])),
    ];
    for (pointer, replacement) in mutations {
        let mut mutated = initialize.clone();
        *mutated.pointer_mut(pointer).expect("pointer") = replacement;
        assert!(!valid(&request, &mutated), "{pointer} accepted");
        let bytes = serde_json::to_vec(&mutated).expect("bytes");
        assert!(
            codec::decode(&bytes, common::BODY_MAX).is_err(),
            "{pointer} decoded"
        );
    }
    let mut extra = initialize.clone();
    extra["params"]["body"]["extra"] = Value::from(1);
    assert!(!valid(&request, &extra));
    let mut missing = initialize;
    missing["params"]["body"]
        .as_object_mut()
        .expect("body")
        .remove("client");
    assert!(!valid(&request, &missing));
}

fn device_grant_fixtures() -> [&'static str; 5] {
    [
        include_str!("fixtures/identity/device_grant/empty.json"),
        include_str!("fixtures/identity/device_grant/granted.json"),
        include_str!("fixtures/identity/device_grant/withheld.not_granted_at_pairing.json"),
        include_str!("fixtures/identity/device_grant/withheld.team_policy.json"),
        include_str!("fixtures/identity/device_grant/withheld.revoked.json"),
    ]
}

#[test]
fn every_device_grant_fixture_validates_against_the_export() {
    let schema = hv_contracts::identity::device_grant::schema::document();
    for fixture in device_grant_fixtures() {
        hv_contracts::identity::device_grant::decode(fixture.as_bytes()).expect("fixture decodes");
        let instance = serde_json::from_str(fixture).expect("fixture JSON");
        let mut errors = Vec::new();
        validate(&schema, &instance, "device_grant", &mut errors);
        assert!(errors.is_empty(), "{fixture}: {}", errors.join("; "));
    }
}

#[test]
fn device_grant_wire_enums_agree_with_serde_and_the_schema() {
    wire_enum_agrees::<hv_contracts::identity::device_grant::DeviceGrantId>();
    wire_enum_agrees::<hv_contracts::identity::device_grant::DeviceGrantWithheldReason>();
}

fn schema_refuses_device_grant(schema: &Value, instance: &Value, case: &str) {
    assert!(
        !valid(schema, instance),
        "device grant schema accepted {case}: {instance}"
    );
    let bytes = serde_json::to_vec(instance).expect("encode mutation");
    assert!(
        hv_contracts::identity::device_grant::decode(&bytes).is_err(),
        "decoder accepted {case}"
    );
}

#[test]
fn device_grant_schema_refuses_expressible_decoder_refusals() {
    use hv_contracts::identity::device_grant::DeviceGrantId;
    use serde_json::json;

    let schema = hv_contracts::identity::device_grant::schema::document();
    let granted: Value = serde_json::from_str(device_grant_fixtures()[1]).unwrap();
    let withheld: Value = serde_json::from_str(device_grant_fixtures()[4]).unwrap();
    for (base, pointer, replacement) in [
        (&granted, "/schema", json!("hypervibe.device-grants/2")),
        (&granted, "/grants/0", json!("device:future")),
        (&granted, "/grants/0", json!("DEVICE:INTERACTIVE")),
        (&withheld, "/withheld/0/grant", json!("device:future")),
        (&withheld, "/withheld/0/reason", json!("unknown")),
        (&granted, "/connection/deployment_id", json!("")),
        (
            &granted,
            "/connection/organization_id",
            json!("x".repeat(37)),
        ),
        (&granted, "/connection/connection_id", json!(" ".repeat(36))),
        (&granted, "/revision", json!(0)),
        (&granted, "/revision", json!(-1)),
        (&granted, "/revision", json!(i64::MAX as u64 + 1)),
        (&granted, "/revision", json!(1.5)),
        (&granted, "/revision", json!("1")),
        (&granted, "/revision", Value::Null),
        (&granted, "/grants", Value::Null),
        (&granted, "/withheld", Value::Null),
        (&granted, "/connection", Value::Null),
        (
            &granted,
            "/grants",
            json!(vec!["device:interactive"; DeviceGrantId::ALL.len() + 1]),
        ),
        (
            &withheld,
            "/withheld",
            json!(vec![
                withheld["withheld"][0].clone();
                DeviceGrantId::ALL.len() + 1
            ]),
        ),
    ] {
        let mut mutated = base.clone();
        *mutated.pointer_mut(pointer).expect("mutation pointer") = replacement;
        schema_refuses_device_grant(&schema, &mutated, pointer);
    }
    for path in ["", "/connection", "/withheld/0"] {
        let members: Vec<_> = withheld
            .pointer(path)
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        for member in members {
            let mut missing = withheld.clone();
            missing
                .pointer_mut(path)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove(&member);
            schema_refuses_device_grant(&schema, &missing, &format!("{path}: missing {member}"));
        }
        let mut extra = withheld.clone();
        extra
            .pointer_mut(path)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("extra".to_owned(), json!(true));
        schema_refuses_device_grant(&schema, &extra, &format!("{path}: unknown member"));
    }
    for instance in [Value::Null, json!([]), json!(true)] {
        schema_refuses_device_grant(&schema, &instance, "non-record");
    }
    let mut maximum = granted;
    maximum["revision"] = json!(i64::MAX);
    assert!(
        valid(&schema, &maximum),
        "maximum revision must validate exactly"
    );
}

/// Lines of `source` that name a dynamic JSON value, outside comments.
fn dynamic_value_uses(source: &str) -> Vec<String> {
    source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .filter(|line| {
            line.contains("serde_json::Value")
                || line.contains("serde_json::from_value")
                || line.contains("serde_json::to_value")
                || (line.contains("use serde_json") && line.contains("Value"))
        })
        .map(str::to_owned)
        .collect()
}

/// The body module and the two feature-free modules it decodes through. The
/// rest of the crate (`settings` carries values as JSON by design) is not
/// the conversation decoder.
#[test]
fn the_body_module_never_decodes_into_a_dynamic_value() {
    assert_eq!(
        dynamic_value_uses("use serde_json::{json, Value};").len(),
        1
    );
    assert_eq!(dynamic_value_uses("let v: serde_json::Value = x;").len(), 1);
    assert!(dynamic_value_uses("// serde_json::Value in a comment").is_empty());

    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = vec![src.join("ident.rs"), src.join("model.rs")];
    let mut stack = vec![src.join("conversation")];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read the conversation module") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
            } else {
                files.push(path);
            }
        }
    }
    let mut scanned = 0;
    let mut found = Vec::new();
    for path in files {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if name == "schema.rs" || name == "registration.rs" || !name.ends_with(".rs") {
            continue;
        }
        scanned += 1;
        let source = fs::read_to_string(&path).expect("read source");
        for line in dynamic_value_uses(&source) {
            found.push(format!("{}: {line}", path.display()));
        }
    }
    assert!(scanned >= 12, "scanned only {scanned} files");
    assert!(found.is_empty(), "{}", found.join("\n"));
}
