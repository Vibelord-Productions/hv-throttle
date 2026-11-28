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
//!
//! The run record on a wire (`run_receipt::record`, `hypervibe.run-record/1`)
//! is held the same way: its schema is `schema/run-receipt/run_record.schema.json`
//! beside the receipt's, its golden documents are `conformance/run-record/`
//! (the Work half of each golden receipt's fixture; `HV_CONFORMANCE_OUT_RECORD`
//! names their copy), and its section is at the end of this file.

mod run_receipt_fixtures;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use hv_contracts::eval::RejectCategory;
use hv_contracts::ident::{
    BoundedVec, ID_MAX_BYTES, NAME_MAX_BYTES, TEXT_MAX_BYTES, is_token_byte,
};
use hv_contracts::run_receipt::join::RunRecord;
use hv_contracts::run_receipt::record::{
    self, AttemptRecordDocument, JobRefDocument, RUN_RECORD_MAX_BYTES, RUN_RECORD_SCHEMA,
    RunRecordDocument, RunRecordError,
};
use hv_contracts::run_receipt::{
    AttemptState, JobPurpose, RUN_RECEIPT_ATTEMPTS_MAX, RUN_RECEIPT_LINES_MAX, RunReceipt, decode,
    schema,
};
use run_receipt_fixtures::{
    attempt, call, calls, complete_run, id, incomplete_run, name, op, reconciling_run, rejected,
    rejected_run, run, run_attempt,
};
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
        (
            schema::RECORD_FILE_NAME.to_owned(),
            schema::render(&schema::record_document()),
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
            "a1df92ead4f7da057a2b28d3302166e48671b12b3d1848bbc38ad40979d45481",
        ),
        (
            "incomplete.json",
            "42b1726ef8a01d07e39230047b3a893d782b4ca5f0cbe1218b3db3193603fac1",
        ),
        (
            "reconciling.json",
            "acec78a6ec99ed917889f6dd6255a145b5c01b64b379ceca6e0ff48cf3c66120",
        ),
        (
            "rejected.json",
            "343fd4d636d10c2d17540d465cd61386fbf44c15ba8bee9d007bafe5f7c9abc2",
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

// ------------------------------------------------------------ the run record

/// The folder of the golden run records, beside the golden receipts.
fn record_golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("conformance")
        .join("run-record")
}

fn record_golden(document: &RunRecordDocument) -> String {
    let mut text = serde_json::to_string_pretty(document).expect("serialize");
    text.push('\n');
    text
}

/// The fixture runs whose records are golden: the Work half of each golden
/// receipt.
const RECORD_FIXTURES: [Fixture; 4] = [
    ("complete.json", complete_run),
    ("incomplete.json", incomplete_run),
    ("rejected.json", rejected_run),
    ("reconciling.json", reconciling_run),
];

/// The golden run records, by file name: the fixture's record, its document
/// and the document's text.
fn record_goldens() -> BTreeMap<String, (RunRecord, RunRecordDocument, String)> {
    RECORD_FIXTURES
        .into_iter()
        .map(|(name, records)| {
            let run = records().run;
            let document = RunRecordDocument::from_record(&run).expect("the record has a document");
            let text = record_golden(&document);
            (name.to_owned(), (run, document, text))
        })
        .collect()
}

/// `HV_CONFORMANCE_BLESS=1` rewrites `conformance/run-record/`;
/// `HV_CONFORMANCE_OUT_RECORD=<dir>` also writes a copy under
/// `<dir>/run-receipt/`.
#[test]
fn golden_run_records_match_their_builders() {
    let files: BTreeMap<String, String> = record_goldens()
        .into_iter()
        .map(|(name, (_, _, text))| (name, text))
        .collect();
    let problems = compare(
        &record_golden_dir(),
        &files,
        "HV_CONFORMANCE_BLESS",
        "HV_CONFORMANCE_OUT_RECORD",
    );
    assert!(
        problems.is_empty(),
        "run record golden drift (bless with HV_CONFORMANCE_BLESS=1):\n{}",
        problems.join("\n")
    );
}

/// Every checked-in golden record decodes to the document its builder
/// gives, re-encodes to its own bytes, validates against the export, and is
/// the fixture's record again.
#[test]
fn golden_run_records_decode_round_trip_and_validate() {
    let schema = schema::record_document();
    for (name, (run, document, text)) in record_goldens() {
        let found = fs::read_to_string(record_golden_dir().join(&name))
            .unwrap_or_else(|error| panic!("{name}: expected golden is missing: {error}"));
        let decoded = record::decode(found.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(decoded, document, "{name}");
        assert_eq!(record_golden(&decoded), text, "{name}");
        let compact = record::encode(&decoded).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            record::decode(&compact).unwrap_or_else(|e| panic!("{name}: {e}")),
            document,
            "{name}: the compact form"
        );
        let value: Value = serde_json::from_str(&found).expect("JSON");
        let mut errors = Vec::new();
        validate(&schema, &value, &name, &mut errors);
        assert!(errors.is_empty(), "{name}:\n{}", errors.join("\n"));
        assert_eq!(decoded.into_record().expect("the record"), run, "{name}");
    }
}

/// The receipt assembled from a record that crossed the wire is, byte for
/// byte, the golden receipt assembled from the record itself.
#[test]
fn a_record_that_crossed_the_wire_assembles_the_same_receipt() {
    let receipts = goldens();
    for (name, records) in RECORD_FIXTURES {
        let mut crossed = records();
        let bytes = record::encode(
            &RunRecordDocument::from_record(&crossed.run).expect("the record has a document"),
        )
        .expect("encode");
        crossed.run = record::decode(&bytes)
            .expect("decode")
            .into_record()
            .expect("the record");
        let receipt = crossed.assemble().expect("the fixture assembles");
        let (_, text) = receipts.get(name).expect("the golden receipt");
        assert_eq!(golden(&receipt), *text, "{name}");
    }
}

#[test]
fn the_run_record_export_stays_inside_the_subset() {
    let document = schema::record_document();
    assert_eq!(document["$schema"], schema::DIALECT);
    assert_eq!(document["$id"], schema::RECORD_FILE_NAME);
    assert_eq!(document["properties"]["schema"]["const"], RUN_RECORD_SCHEMA);
    let mut problems = Vec::new();
    subset_violations(&document, "", &mut problems);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// The run record's validator refuses what its decoder refuses: an unknown
/// member at each depth, a missing member, another schema, an attempt
/// numbered 0, a word outside each vocabulary, an over-long id, an operation
/// id of another length, a disposition tagged by the old `decision`, and
/// lists one over their bounds.
#[test]
fn the_run_record_validator_refuses_what_the_decoder_refuses() {
    let schema = schema::record_document();
    let goldens = record_goldens();
    let edits: [Sabotage; 16] = [
        ("incomplete.json", "an unknown member", |v| {
            v["receipt"] = json!(null);
        }),
        ("incomplete.json", "an unknown member of an attempt", |v| {
            v["attempts"][0]["attempt"] = json!("run-1#1");
        }),
        ("incomplete.json", "an unknown member of a job", |v| {
            v["attempts"][0]["jobs"][0]["state"] = json!("passed");
        }),
        ("incomplete.json", "a missing verdict", |v| {
            v.as_object_mut().expect("object").remove("verdict");
        }),
        ("incomplete.json", "a missing disposition", |v| {
            v.as_object_mut().expect("object").remove("disposition");
        }),
        ("incomplete.json", "a missing work cut", |v| {
            v.as_object_mut().expect("object").remove("work_cut");
        }),
        ("complete.json", "the receipt's schema", |v| {
            v["schema"] = json!("hypervibe.run-receipt/1");
        }),
        ("complete.json", "an attempt numbered 0", |v| {
            v["attempts"][0]["number"] = json!(0);
        }),
        ("complete.json", "an attempt numbered past 32 bits", |v| {
            v["attempts"][0]["number"] = json!(4_294_967_296_u64);
        }),
        ("complete.json", "a state outside the vocabulary", |v| {
            v["attempts"][0]["state"] = json!("done");
        }),
        ("complete.json", "a purpose outside the vocabulary", |v| {
            v["attempts"][0]["jobs"][0]["purpose"] = json!("deploy");
        }),
        ("complete.json", "an over-long task", |v| {
            v["task"] = json!("a".repeat(129));
        }),
        ("complete.json", "an operation id of another length", |v| {
            v["operation_id"] = json!("op-1");
        }),
        ("rejected.json", "a disposition tagged by decision", |v| {
            let kind = v["disposition"]["kind"].take();
            let object = v["disposition"].as_object_mut().expect("object");
            object.remove("kind");
            object.insert("decision".to_owned(), kind);
        }),
        ("complete.json", "one attempt over the bound", |v| {
            let one = v["attempts"][0].clone();
            v["attempts"] = Value::Array(vec![one; RUN_RECEIPT_ATTEMPTS_MAX + 1]);
        }),
        (
            "complete.json",
            "one operation over an attempt's bound",
            |v| {
                let one = v["attempts"][0]["operation_id"].clone();
                v["attempts"][0]["operations"] = Value::Array(vec![one; RUN_RECEIPT_LINES_MAX + 1]);
            },
        ),
    ];
    for (golden, case, edit) in edits {
        let (_, document, _) = goldens.get(golden).expect("the golden");
        let base = serde_json::to_value(document).expect("serialize");
        assert!(valid(&schema, &base), "{golden} validates");
        let mut value = base.clone();
        edit(&mut value);
        assert_ne!(value, base, "{case}: the edit changes the document");
        assert!(!valid(&schema, &value), "the schema accepts {case}");
        let bytes = serde_json::to_vec(&value).expect("bytes");
        assert!(
            record::decode(&bytes).is_err(),
            "the decoder accepts {case}"
        );
    }
}

/// Another schema's name is refused by its own typed error, by the decoder
/// and by the encoder.
#[test]
fn a_run_record_of_another_schema_is_refused_by_name() {
    let (_, mut document, _) = record_goldens()
        .remove("complete.json")
        .expect("the golden");
    document.schema = "hypervibe.run-record/2".to_owned();
    let expected = RunRecordError::Schema {
        found: "hypervibe.run-record/2".to_owned(),
    };
    assert_eq!(document.check(), Err(expected.clone()));
    assert_eq!(record::encode(&document), Err(expected.clone()));
    let bytes = serde_json::to_vec(&document).expect("bytes");
    assert_eq!(record::decode(&bytes), Err(expected));
}

/// A document of `attempts` attempts, attempt `n` listing `operations[n-1]`
/// model-call operations and `jobs[n-1]` jobs (none past the slice's end),
/// built member by member, never through `from_record`, so the document's
/// own check is what a test reads.
fn filled(attempts: u32, operations: &[usize], jobs: &[usize]) -> RunRecordDocument {
    let (_, mut document, _) = record_goldens()
        .remove("complete.json")
        .expect("the golden");
    let mut k = 0_u32;
    let mut list = Vec::new();
    for n in 1..=attempts {
        let index = usize::try_from(n - 1).expect("index");
        let ops: Vec<_> = (0..operations.get(index).copied().unwrap_or(0))
            .map(|_| {
                k += 1;
                call(k)
            })
            .collect();
        let linked: Vec<_> = (0..jobs.get(index).copied().unwrap_or(0))
            .map(|j| JobRefDocument {
                job: id(&format!("job-{n}-{j}")),
                purpose: JobPurpose::Build,
            })
            .collect();
        list.push(AttemptRecordDocument {
            number: std::num::NonZeroU32::new(n).expect("from 1"),
            operation_id: op(n),
            state: AttemptState::Completed,
            operations: BoundedVec::new(ops).expect("within an attempt's bound"),
            jobs: BoundedVec::new(linked).expect("within an attempt's bound"),
        });
    }
    document.attempts = BoundedVec::new(list).expect("within the attempts' bound");
    document
}

/// Each attempt's list is within its own bound, yet the lists together name
/// more operations, or more jobs, than a receipt holds lines: refused by a
/// running sum, with the typed error, by the check, the encoder and the
/// decoder. Exactly the bound passes.
#[test]
fn the_run_record_sums_operations_and_jobs_over_all_attempts() {
    let half = RUN_RECEIPT_LINES_MAX / 2;
    let exact = filled(
        2,
        &[half, RUN_RECEIPT_LINES_MAX - half],
        &[half, RUN_RECEIPT_LINES_MAX - half],
    );
    assert_eq!(exact.check(), Ok(()));
    let bytes = record::encode(&exact).expect("exactly the bound encodes");
    assert_eq!(
        record::decode(&bytes).expect("exactly the bound decodes"),
        exact
    );

    let operations = filled(2, &[half + 1, RUN_RECEIPT_LINES_MAX - half], &[]);
    let expected = RunRecordError::TooManyOperations {
        operations: RUN_RECEIPT_LINES_MAX + 1,
    };
    assert_eq!(operations.check(), Err(expected.clone()));
    assert_eq!(record::encode(&operations), Err(expected.clone()));
    let bytes = serde_json::to_vec(&operations).expect("bytes");
    assert_eq!(record::decode(&bytes), Err(expected));

    let jobs = filled(3, &[], &[half, 1, RUN_RECEIPT_LINES_MAX - half]);
    let expected = RunRecordError::TooManyJobs {
        jobs: RUN_RECEIPT_LINES_MAX + 1,
    };
    assert_eq!(jobs.check(), Err(expected.clone()));
    assert_eq!(record::encode(&jobs), Err(expected.clone()));
    let bytes = serde_json::to_vec(&jobs).expect("bytes");
    assert_eq!(record::decode(&bytes), Err(expected));
}

/// A record whose lists pass a bound, or whose attempt is another run's,
/// has no document: `from_record` refuses each with its typed error.
#[test]
fn a_record_past_a_bound_or_with_another_runs_attempt_has_no_document() {
    let mut many = run(Vec::new());
    many.attempts = (1..=u32::try_from(RUN_RECEIPT_ATTEMPTS_MAX + 1).expect("u32"))
        .map(|n| attempt(n, &[]))
        .collect();
    assert!(matches!(
        RunRecordDocument::from_record(&many),
        Err(RunRecordError::Bound {
            field: "attempts",
            ..
        })
    ));

    let long = u32::try_from(RUN_RECEIPT_LINES_MAX + 1).expect("u32");
    let listed = run(vec![calls(attempt(1, &[]), 1..=long)]);
    assert!(matches!(
        RunRecordDocument::from_record(&listed),
        Err(RunRecordError::Bound {
            field: "operations",
            ..
        })
    ));

    let half = u32::try_from(RUN_RECEIPT_LINES_MAX / 2).expect("u32");
    let summed = run(vec![
        calls(attempt(1, &[]), 1..=half + 1),
        calls(attempt(2, &[]), half + 2..=2 * half + 1),
    ]);
    assert_eq!(
        RunRecordDocument::from_record(&summed),
        Err(RunRecordError::TooManyOperations {
            operations: RUN_RECEIPT_LINES_MAX + 1
        })
    );

    let mut foreign = attempt(2, &[]);
    foreign.attempt = run_attempt("run-2", 2);
    let other = run(vec![attempt(1, &[]), foreign]);
    assert_eq!(
        RunRecordDocument::from_record(&other),
        Err(RunRecordError::AttemptOfAnotherRun {
            number: 2,
            found: id("run-2"),
        })
    );
}

/// More bytes than one document holds are refused before any parse.
#[test]
fn a_run_record_over_the_byte_bound_is_refused_unparsed() {
    let bytes = vec![b' '; RUN_RECORD_MAX_BYTES + 1];
    assert_eq!(
        record::decode(&bytes),
        Err(RunRecordError::TooLarge {
            len: RUN_RECORD_MAX_BYTES + 1
        })
    );
}

/// The largest legal run record: every attempt the bound allows, as many
/// model-call operations and jobs as a receipt holds lines, every id, name
/// and text at its byte bound, a rejection with the longest text. It
/// encodes within `RUN_RECORD_MAX_BYTES`, so no legal record is refused for
/// its size, and it decodes to itself.
#[test]
fn the_largest_legal_run_record_fits_the_byte_bound() {
    let attempts = u32::try_from(RUN_RECEIPT_ATTEMPTS_MAX).expect("u32");
    let mut document = filled(attempts, &[RUN_RECEIPT_LINES_MAX], &[]);
    let wide = |prefix: &str, n: usize| {
        format!("{prefix}{n:0width$}", width = ID_MAX_BYTES - prefix.len())
    };
    let jobs: Vec<JobRefDocument> = (0..RUN_RECEIPT_LINES_MAX)
        .map(|j| JobRefDocument {
            job: id(&wide("j", j)),
            purpose: JobPurpose::Verification,
        })
        .collect();
    let mut list = document.attempts.clone().into_inner();
    list[0].jobs = BoundedVec::new(jobs).expect("within an attempt's bound");
    document.attempts = BoundedVec::new(list).expect("within the attempts' bound");
    document.task = id(&wide("t", 0));
    document.run = id(&wide("r", 0));
    document.base_revision = Some(name(&"b".repeat(NAME_MAX_BYTES)));
    document.candidate_revision = Some(name(&"c".repeat(NAME_MAX_BYTES)));
    document.disposition = Some(rejected(
        RejectCategory::InsufficientEvidence,
        Some(&"x".repeat(TEXT_MAX_BYTES)),
    ));
    assert_eq!(document.check(), Ok(()));
    let bytes = record::encode(&document).expect("the largest legal record encodes");
    assert!(
        bytes.len() <= RUN_RECORD_MAX_BYTES,
        "{} bytes exceed {RUN_RECORD_MAX_BYTES}",
        bytes.len()
    );
    eprintln!(
        "run record max-fill: {} bytes of {RUN_RECORD_MAX_BYTES}",
        bytes.len()
    );
    assert_eq!(record::decode(&bytes).expect("it decodes"), document);

    let mut list = document.attempts.clone().into_inner();
    let mut operations = list[1].operations.clone().into_inner();
    operations.push(call(1_000_000));
    list[1].operations = BoundedVec::new(operations).expect("within an attempt's bound");
    document.attempts = BoundedVec::new(list).expect("within the attempts' bound");
    assert_eq!(
        document.check(),
        Err(RunRecordError::TooManyOperations {
            operations: RUN_RECEIPT_LINES_MAX + 1
        })
    );
}

/// A document that decodes always has a record. An id may hold `#`, which
/// no run of an attempt id may: a document whose run holds it beside an
/// attempt passes the schema (the alphabet is the id's) and is refused by
/// the decoder with the attempt id's own words. Without an attempt the same
/// run names a record.
#[test]
fn a_document_whose_run_cannot_name_an_attempt_is_refused_at_decode() {
    let (_, document, _) = record_goldens()
        .remove("complete.json")
        .expect("the golden");
    let mut value = serde_json::to_value(&document).expect("serialize");
    value["run"] = json!("run#1");
    assert!(
        valid(&schema::record_document(), &value),
        "the schema cannot see it: the id alphabet holds the separator"
    );
    let bytes = serde_json::to_vec(&value).expect("bytes");
    let observed = record::decode(&bytes);
    assert!(
        matches!(observed, Err(RunRecordError::Run { .. })),
        "OBSERVED {:?}",
        observed.map(|document| document.run)
    );
    value["attempts"] = json!([]);
    let bytes = serde_json::to_vec(&value).expect("bytes");
    let decoded = record::decode(&bytes).expect("no attempt, no attempt id");
    assert!(decoded.into_record().is_ok());
}

/// A document built by hand is checked before it becomes a record.
#[test]
fn a_hand_built_document_is_checked_before_it_becomes_a_record() {
    let (_, mut document, _) = record_goldens()
        .remove("complete.json")
        .expect("the golden");
    document.schema = "hypervibe.run-record/2".to_owned();
    assert_eq!(
        document.into_record(),
        Err(RunRecordError::Schema {
            found: "hypervibe.run-record/2".to_owned()
        })
    );
}
