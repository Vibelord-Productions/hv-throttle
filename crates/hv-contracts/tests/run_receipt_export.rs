//! The run receipt's checked-in export and golden documents.
//!
//! `schema/run-receipt/run_receipt.schema.json` is exactly what
//! `run_receipt::schema::document` renders, and the golden receipts under
//! `conformance/run-receipt/` are exactly what `run_receipt::assemble` builds
//! from the fixture records. A missing, differing or stale file fails.
//! `HV_SCHEMA_BLESS=1` rewrites the export and `HV_CONFORMANCE_BLESS=1` the
//! goldens; `HV_SCHEMA_OUT=<dir>` and `HV_CONFORMANCE_OUT=<dir>` also write
//! a copy under `<dir>/run-receipt/` (a buildctl job artifact, since a
//! managed job cannot write the source tree back).
//!
//! The export stays inside the lanes2 schema subset, every golden decodes,
//! round-trips and validates against the export, and the validator refuses
//! what the decoder refuses.

mod run_receipt_fixtures;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use hv_contracts::ident::{NAME_MAX_BYTES, is_token_byte};
use hv_contracts::run_receipt::{RunReceipt, decode, schema};
use run_receipt_fixtures::{complete_run, incomplete_run, reconciling_run, rejected_run};
use serde_json::{Value, json};

const SUBDIR: &str = "run-receipt";

fn schema_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("schema")
        .join(SUBDIR)
}

fn evidence_schema_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("schema")
        .join("inference")
}

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("conformance")
        .join(SUBDIR)
}

fn golden(receipt: &RunReceipt) -> String {
    let mut text = serde_json::to_string_pretty(receipt).expect("serialize");
    text.push('\n');
    text
}

/// The golden receipts, by file name.
fn goldens() -> BTreeMap<String, (RunReceipt, String)> {
    [
        ("complete.json", complete_run()),
        ("incomplete.json", incomplete_run()),
        ("rejected.json", rejected_run()),
        ("reconciling.json", reconciling_run()),
    ]
    .into_iter()
    .map(|(name, records)| {
        let receipt = records.assemble().expect("the fixture assembles");
        let text = golden(&receipt);
        (name.to_owned(), (receipt, text))
    })
    .collect()
}

fn export() -> BTreeMap<String, String> {
    BTreeMap::from([
        (
            schema::FILE_NAME.to_owned(),
            schema::render(&schema::document()),
        ),
        (
            "run_receipt_arguments.schema.json".to_owned(),
            schema::render(&schema::arguments_document()),
        ),
    ])
}

fn evidence_export() -> BTreeMap<String, String> {
    BTreeMap::from([(
        schema::EVIDENCE_FILE_NAME.to_owned(),
        schema::render(&schema::evidence_document()),
    )])
}

fn write_all(dir: &Path, files: &BTreeMap<String, String>) {
    fs::create_dir_all(dir).expect("create the directory");
    for (name, text) in files {
        fs::write(dir.join(name), text).expect("write a file");
    }
}

/// Bless when asked, copy out when asked, then compare `dir` with `files`.
fn compare(dir: &Path, files: &BTreeMap<String, String>, bless: &str, out: &str) -> Vec<String> {
    let before: BTreeMap<_, _> = files
        .keys()
        .map(|name| (name.clone(), fs::read_to_string(dir.join(name)).ok()))
        .collect();
    let differed = files
        .iter()
        .any(|(name, text)| before.get(name).and_then(Option::as_deref) != Some(text));
    let mode = if std::env::var_os(bless).is_some() {
        "bless"
    } else {
        "check"
    };
    eprintln!("run receipt export: mode={mode} differed={differed}");
    if std::env::var_os(bless).is_some() {
        if dir.exists() {
            for entry in fs::read_dir(dir).expect("read the directory") {
                let path = entry.expect("entry").path();
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default();
                if !files.contains_key(name) {
                    fs::remove_file(&path).expect("remove a stale file");
                }
            }
        }
        write_all(dir, files);
    }
    if let Some(out) = std::env::var_os(out) {
        write_all(&Path::new(&out).join(SUBDIR), files);
    }
    let mut problems = Vec::new();
    for (name, text) in files {
        match fs::read_to_string(dir.join(name)) {
            Ok(found) if found == *text => {}
            Ok(_) => problems.push(format!("{name}: differs from its builder")),
            Err(_) => problems.push(format!("{name}: missing")),
        }
    }
    let entries = fs::read_dir(dir).map(|entries| {
        entries
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect::<Vec<_>>()
    });
    for name in entries.unwrap_or_default() {
        if !files.contains_key(&name) {
            problems.push(format!("{name}: stale extra file"));
        }
    }
    problems
}

#[test]
fn checked_in_export_matches_the_generated_schema() {
    let problems = compare(&schema_dir(), &export(), "HV_SCHEMA_BLESS", "HV_SCHEMA_OUT");
    assert!(
        problems.is_empty(),
        "run receipt schema drift (bless with HV_SCHEMA_BLESS=1):\n{}",
        problems.join("\n")
    );
}

// req: INT-FR-20
#[test]
fn checked_in_evidence_export_matches_the_generated_schema() {
    let problems = compare(
        &evidence_schema_dir(),
        &evidence_export(),
        "HV_SCHEMA_BLESS",
        "HV_SCHEMA_OUT_EVIDENCE",
    );
    assert!(
        problems.is_empty(),
        "usage evidence schema drift (bless with HV_SCHEMA_BLESS=1):\n{}",
        problems.join("\n")
    );
}

#[test]
fn golden_receipts_match_their_builders() {
    let files: BTreeMap<String, String> = goldens()
        .into_iter()
        .map(|(name, (_, text))| (name, text))
        .collect();
    let problems = compare(
        &golden_dir(),
        &files,
        "HV_CONFORMANCE_BLESS",
        "HV_CONFORMANCE_OUT",
    );
    assert!(
        problems.is_empty(),
        "run receipt golden drift (bless with HV_CONFORMANCE_BLESS=1):\n{}",
        problems.join("\n")
    );
}

/// Every checked-in golden decodes to the receipt its builder gives,
/// re-encodes to its own bytes and validates against the checked-in export.
// req: INT-FR-20
#[test]
fn golden_receipts_decode_round_trip_and_validate() {
    let schema = schema::document();
    for (name, (receipt, text)) in goldens() {
        let found = fs::read_to_string(golden_dir().join(&name))
            .unwrap_or_else(|error| panic!("{name}: expected golden is missing: {error}"));
        let decoded = decode(found.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(decoded, receipt, "{name}");
        assert_eq!(golden(&decoded), text, "{name}");
        let value: Value = serde_json::from_str(&found).expect("JSON");
        let mut errors = Vec::new();
        validate(&schema, &value, &name, &mut errors);
        assert!(errors.is_empty(), "{name}:\n{}", errors.join("\n"));
    }
}

// ------------------------------------------------------------ the subset

/// The keywords of the lanes2 subset the `rocket.app/1` export uses.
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

/// Every subset rule `schema` breaks, with its path: a keyword outside the
/// subset, an object that is not strict or has a member that is not
/// required, a string without an alphabet or a byte bound, an array without
/// `maxItems`.
fn subset_violations(schema: &Value, path: &str, out: &mut Vec<String>) {
    let Some(map) = schema.as_object() else {
        out.push(format!("{path}: schema is not an object"));
        return;
    };
    for key in map.keys() {
        if !ALLOWED.contains(&key.as_str()) {
            out.push(format!("{path}: keyword {key} outside the subset"));
        }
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
            for (name, sub) in map
                .get("properties")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
            {
                if !required.contains(name.as_str()) {
                    out.push(format!("{path}: member {name} is not required"));
                }
                subset_violations(sub, &format!("{path}/{name}"), out);
            }
        }
        Some("string") if !map.contains_key("enum") && !map.contains_key("const") => {
            if !map.contains_key("x-lanes-alphabet") {
                out.push(format!("{path}: string without an alphabet"));
            }
            if !map.contains_key("maxLength") || !map.contains_key("x-lanes-max-bytes") {
                out.push(format!("{path}: string without a byte bound"));
            }
        }
        Some("array") => {
            if !map.contains_key("maxItems") {
                out.push(format!("{path}: array without maxItems"));
            }
            if let Some(items) = map.get("items") {
                subset_violations(items, &format!("{path}/items"), out);
            }
        }
        _ => {}
    }
    for (index, option) in map
        .get("oneOf")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        subset_violations(option, &format!("{path}/oneOf/{index}"), out);
    }
}

#[test]
fn the_export_stays_inside_the_subset() {
    let document = schema::document();
    assert_eq!(document["$schema"], schema::DIALECT);
    assert_eq!(document["$id"], schema::FILE_NAME);
    let mut problems = Vec::new();
    subset_violations(&document, "", &mut problems);
    assert!(problems.is_empty(), "{}", problems.join("\n"));

    let planted = json!({
        "type": "object",
        "properties": {
            "loose": { "type": "string" },
            "list": { "type": "array", "items": { "type": "integer" } },
            "extra": { "type": "integer", "format": "int64" }
        },
        "required": ["list"]
    });
    let mut caught = Vec::new();
    subset_violations(&planted, "", &mut caught);
    for expected in [
        "object without additionalProperties",
        "member loose is not required",
        "string without an alphabet",
        "string without a byte bound",
        "array without maxItems",
        "keyword format outside the subset",
    ] {
        assert!(
            caught.iter().any(|problem| problem.contains(expected)),
            "the subset check misses {expected}: {caught:?}"
        );
    }
}

// ------------------------------------------------------------ the validator

/// Validate `instance` against `schema` over the subset's keywords.
fn validate(schema: &Value, instance: &Value, path: &str, errors: &mut Vec<String>) {
    if let Some(options) = schema.get("oneOf").and_then(Value::as_array) {
        let matching = options
            .iter()
            .filter(|option| valid(option, instance))
            .count();
        if matching != 1 {
            errors.push(format!("{path}: {matching} oneOf alternatives match"));
        }
        return;
    }
    if let Some(constant) = schema.get("const")
        && instance != constant
    {
        errors.push(format!("{path}: {instance} is not {constant}"));
    }
    if let Some(values) = schema.get("enum").and_then(Value::as_array)
        && !values.contains(instance)
    {
        errors.push(format!("{path}: {instance} is not in the enum"));
    }
    let integer = |key: &str| schema.get(key).and_then(as_integer);
    match schema.get("type").and_then(Value::as_str) {
        Some("object") => {
            let Some(map) = instance.as_object() else {
                errors.push(format!("{path}: not an object"));
                return;
            };
            let properties = schema.get("properties").and_then(Value::as_object);
            for name in schema
                .get("required")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if !map.contains_key(name) {
                    errors.push(format!("{path}: missing member {name}"));
                }
            }
            for (name, value) in map {
                match properties.and_then(|p| p.get(name)) {
                    Some(sub) => validate(sub, value, &format!("{path}/{name}"), errors),
                    None => errors.push(format!("{path}: unknown member {name}")),
                }
            }
        }
        Some("string") => {
            let Some(text) = instance.as_str() else {
                errors.push(format!("{path}: not a string"));
                return;
            };
            let len = i128::try_from(text.len()).unwrap_or(i128::MAX);
            if integer("minLength").is_some_and(|min| len < min)
                || integer("maxLength").is_some_and(|max| len > max)
            {
                errors.push(format!("{path}: length {len} out of bounds"));
            }
            if schema.get("x-lanes-alphabet") == Some(&json!("token"))
                && !text.bytes().all(is_token_byte)
            {
                errors.push(format!("{path}: not a token"));
            }
        }
        Some("integer") => {
            let Some(value) = as_integer(instance) else {
                errors.push(format!("{path}: not an integer"));
                return;
            };
            if integer("minimum").is_some_and(|min| value < min)
                || integer("maximum").is_some_and(|max| value > max)
            {
                errors.push(format!("{path}: {value} out of range"));
            }
        }
        Some("boolean") if !instance.is_boolean() => {
            errors.push(format!("{path}: not a boolean"));
        }
        Some("null") if !instance.is_null() => errors.push(format!("{path}: not null")),
        Some("array") => {
            let Some(items) = instance.as_array() else {
                errors.push(format!("{path}: not an array"));
                return;
            };
            if integer("maxItems").is_some_and(|max| i128::try_from(items.len()).unwrap_or(0) > max)
            {
                errors.push(format!("{path}: too many items"));
            }
            if let Some(item) = schema.get("items") {
                for (index, value) in items.iter().enumerate() {
                    validate(item, value, &format!("{path}/{index}"), errors);
                }
            }
        }
        _ => {}
    }
}

fn valid(schema: &Value, instance: &Value) -> bool {
    let mut errors = Vec::new();
    validate(schema, instance, "", &mut errors);
    errors.is_empty()
}

fn as_integer(value: &Value) -> Option<i128> {
    value
        .as_i64()
        .map(i128::from)
        .or_else(|| value.as_u64().map(i128::from))
}

/// A named edit of a golden receipt that both the schema and the decoder
/// must refuse: the golden's file name, the case and the edit.
type Sabotage = (&'static str, &'static str, fn(&mut Value));

/// A golden's file name and the builder of its fixture records.
type Fixture = (&'static str, fn() -> run_receipt_fixtures::Records);

/// The validator refuses what the decoder refuses: an amount on an unknown
/// line, a missing verdict member, a spelling outside the vocabulary, an
/// over-long id, an unknown member, a rejection with an unknown category or
/// an over-bound text, a disposition tagged by the old `decision`, and a
/// candidate shorter than a git object id.
#[test]
fn the_validator_refuses_what_the_decoder_refuses() {
    let schema = schema::document();
    let goldens = goldens();
    let edits: [Sabotage; 14] = [
        ("incomplete.json", "an amount on an unknown line", |v| {
            v["attempts"][1]["lines"][0]["cost"]["micros"] = json!(0);
        }),
        ("incomplete.json", "a missing verdict", |v| {
            v.as_object_mut().expect("object").remove("verdict");
        }),
        ("incomplete.json", "a verdict outside the vocabulary", |v| {
            v["verdict"] = json!("passed");
        }),
        ("incomplete.json", "an over-long attempt id", |v| {
            v["attempts"][0]["attempt"] = json!("a".repeat(129));
        }),
        ("incomplete.json", "an unknown member", |v| {
            v["totals"]["total_micros"] = json!(0);
        }),
        (
            "incomplete.json",
            "a sent outcome outside the vocabulary",
            |v| {
                v["attempts"][2]["lines"][1]["sent"] = json!("lost");
            },
        ),
        ("incomplete.json", "a negative watermark", |v| {
            v["facts_through"] = json!(-1);
        }),
        ("rejected.json", "an unknown rejection category", |v| {
            v["disposition"]["reason"]["category"] = json!("too_slow");
        }),
        ("rejected.json", "an over-bound rejection text", |v| {
            v["disposition"]["reason"]["text"] = json!("a".repeat(4097));
        }),
        ("rejected.json", "a disposition tagged by decision", |v| {
            let kind = v["disposition"]["kind"].take();
            let object = v["disposition"].as_object_mut().expect("object");
            object.remove("kind");
            object.insert("decision".to_owned(), kind);
        }),
        ("complete.json", "a short candidate", |v| {
            v["disposition"]["candidate"] = json!("9f3e5a1b");
        }),
        ("complete.json", "a disposition without answered_via", |v| {
            v["disposition"]
                .as_object_mut()
                .expect("object")
                .remove("answered_via");
        }),
        (
            "rejected.json",
            "answered_via outside the vocabulary",
            |v| {
                v["disposition"]["answered_via"] = json!("mobile");
            },
        ),
        (
            "rejected.json",
            "an unknown member beside answered_via",
            |v| {
                v["disposition"]["answered_on"] = json!("phone");
            },
        ),
    ];
    for (golden, case, edit) in edits {
        let (receipt, _) = goldens.get(golden).expect("the golden");
        let base = serde_json::to_value(receipt).expect("serialize");
        assert!(valid(&schema, &base), "{golden} validates");
        let mut value = base.clone();
        edit(&mut value);
        assert!(!valid(&schema, &value), "the schema accepts {case}");
        let bytes = serde_json::to_vec(&value).expect("bytes");
        assert!(decode(&bytes).is_err(), "the decoder accepts {case}");
    }
}

/// HV-12, CMP-FR-41: the receipt shows where the receiver answered. Work's
/// disposition omits `answered_via` when none is recorded; the receipt
/// writes it as `null` then (FC-T1), and as the word when recorded.
#[test]
fn the_receipt_shows_where_the_receiver_answered() {
    use hv_contracts::conversation::index::AnsweredVia;
    use hv_contracts::eval::Disposition;

    let schema = schema::document();
    let fixtures: [Fixture; 2] = [
        ("complete.json", complete_run),
        ("rejected.json", rejected_run),
    ];
    for (name, fixture) in fixtures {
        let unrecorded = serde_json::to_value(fixture().assemble().expect("assembles")).unwrap();
        assert_eq!(
            unrecorded["disposition"]["answered_via"],
            Value::Null,
            "{name}: not recorded is null on the receipt"
        );

        let mut records = fixture();
        match records.run.disposition.as_mut().expect("a decided fixture") {
            Disposition::Accepted { answered_via, .. }
            | Disposition::Rejected { answered_via, .. } => {
                *answered_via = Some(AnsweredVia::Phone)
            }
        }
        let receipt = records.assemble().expect("assembles");
        let value = serde_json::to_value(&receipt).expect("serialize");
        assert_eq!(
            value["disposition"]["answered_via"],
            json!("phone"),
            "{name}"
        );
        assert!(
            valid(&schema, &value),
            "{name}: the export accepts a phone answer"
        );
        let bytes = serde_json::to_vec(&value).expect("bytes");
        let back = decode(&bytes).expect("the decoder accepts a phone answer");
        assert_eq!(back, receipt, "{name}: the receipt round-trips");
        assert_eq!(
            back.disposition
                .as_ref()
                .and_then(Disposition::answered_via),
            Some(AnsweredVia::Phone)
        );

        let mut null_kept = value.clone();
        null_kept["disposition"]["answered_via"] = Value::Null;
        assert!(valid(&schema, &null_kept), "{name}: null validates");
        let decoded = decode(&serde_json::to_vec(&null_kept).unwrap()).expect("null decodes");
        assert_eq!(
            decoded
                .disposition
                .as_ref()
                .and_then(Disposition::answered_via),
            None
        );
    }
}

/// BEY-7738: the export and the decoder agree on `error_cause`. A bounded
/// word this reader does not know validates and decodes, since the reader
/// keeps it and falls back to the class; a value that is not a bounded word
/// is refused by both.
#[test]
fn the_export_and_the_decoder_keep_an_unknown_cause() {
    let schema = schema::document();
    let goldens = goldens();
    let (receipt, _) = goldens.get("incomplete.json").expect("the golden");
    let base = serde_json::to_value(receipt).expect("serialize");
    let with_cause = |cause: Value| {
        let mut value = base.clone();
        value["attempts"][0]["lines"][2]["outcome"]["error_cause"] = cause;
        value
    };
    let kept = with_cause(json!("segfault"));
    assert!(valid(&schema, &kept), "the schema refuses an unknown word");
    let bytes = serde_json::to_vec(&kept).expect("bytes");
    assert!(
        decode(&bytes).is_ok(),
        "the decoder refuses an unknown word"
    );
    for cause in [
        json!("seg fault"),
        json!(""),
        json!("x".repeat(NAME_MAX_BYTES + 1)),
        json!(7),
    ] {
        let value = with_cause(cause.clone());
        assert!(!valid(&schema, &value), "the schema accepts {cause}");
        let bytes = serde_json::to_vec(&value).expect("bytes");
        assert!(decode(&bytes).is_err(), "the decoder accepts {cause}");
    }
}

/// Every golden receipt is pinned byte for byte for revision 6, so a future
/// change that moves a golden says so here. The additive words of GraphLake's round 4
/// (`conservative`, `held`, `pending_settlement`) moved none. The
/// disposition's `answered_via` (HV-12, CMP-FR-41) adds exactly
/// `"answered_via": null` to each decided golden (complete and rejected);
/// `totals.tokens` (J9, CMP-FR-40) re-pinned all four.
#[test]
fn every_golden_receipt_is_byte_unchanged() {
    use sha2::{Digest as _, Sha256};
    for (name, digest) in [
        (
            "complete.json",
            "3ed922034810d289ff6214e543c2832d28620ea97a898d2bac7464396cf12993",
        ),
        (
            "incomplete.json",
            "aa24dd63cc124fcdfa4a3eee7d8f65a8b6ecf3cc30013379ec57d909e2b1a6d0",
        ),
        (
            "reconciling.json",
            "7b41a834682ab9e9f7f868851a36584312371f13dfc23784de60698b0372e65c",
        ),
        (
            "rejected.json",
            "f86d03f3bb8c6e865d9c860977b80b720955e1edd1b4dab5813459b87ddf38fb",
        ),
    ] {
        let bytes = fs::read(golden_dir().join(name)).expect("a golden receipt");
        assert_eq!(hex::encode(Sha256::digest(&bytes)), digest, "{name}");
    }
}

/// A hold's reservation is never a receipt line's cost: `held` is refused on
/// an inference line and on a job line with its typed error, while
/// `conservative` is an inference estimate only.
#[test]
fn a_held_cost_is_refused_on_every_receipt_line() {
    use hv_contracts::run_receipt::{EstimateBasis, ReceiptError};
    let text = fs::read_to_string(golden_dir().join("complete.json")).expect("a golden");
    assert!(decode(text.as_bytes()).is_ok());
    let with = |from: &str, to: &str| {
        let changed = text.replacen(
            &format!("\"basis\": \"{from}\""),
            &format!("\"basis\": \"{to}\""),
            1,
        );
        assert_ne!(changed, text, "{from} is in the golden");
        decode(changed.as_bytes())
    };
    for from in ["list_price", "resource_rate"] {
        let refused = with(from, "held");
        assert_eq!(
            refused,
            Err(ReceiptError::ReservationCost {
                basis: EstimateBasis::Held
            }),
            "held on the {from} line"
        );
        assert!(refused.unwrap_err().to_string().contains("held"));
    }
    assert!(
        with("list_price", "conservative").is_ok(),
        "an inference estimate"
    );
    assert!(
        matches!(
            with("resource_rate", "conservative"),
            Err(ReceiptError::Invalid { .. })
        ),
        "not a job estimate"
    );
}
