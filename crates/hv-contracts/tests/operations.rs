//! `hypervibe.operations-readings/1` against its recorded pages.
//!
//! Two pages decode and encode back to the same value: the glance's twelve
//! items all `not_served`, and one mixed page with every kind of this
//! version, absent cells, a scope, an owner's word and a stale age; and a
//! page with the owner's need mark, each reading's observed time and a scope
//! naming a conversation (row 5a-11). Three
//! pages are refused: an absent code outside the nine, a reading with both
//! a value and `absent`, and one reading over the list's bound. Inline cases
//! refuse what the form keeps closed: unknown members, free JSON as a value,
//! fractions, another schema id.

use std::fs;
use std::path::PathBuf;

use hv_contracts::operations::{
    AbsentCode, CELL_TEXT_MAX, Cell, MAX_DOCUMENT_BYTES, MAX_READINGS, Outcome, ReadingsDocument,
    ReadingsError, SCHEMA, Unit, Value, decode as decode_bytes, encode, schema,
};
use hv_contracts::schema::{DIALECT, render};
use serde_json::{Value as Json, json};

fn page(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/operations")
        .join(name);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// Decodes through the bounded reader, as every reader of the form does.
fn decode(text: &str) -> Result<ReadingsDocument, ReadingsError> {
    decode_bytes(text.as_bytes())
}

/// Decodes the page and checks that encoding gives the page's value back.
fn round_trip(name: &str) -> ReadingsDocument {
    let text = page(name);
    let document = decode(&text).unwrap_or_else(|e| panic!("{name} decodes: {e}"));
    let bytes = encode(&document).expect("encodes within the bound");
    let encoded: Json = serde_json::from_slice(&bytes).expect("the encoding is JSON");
    let recorded: Json = serde_json::from_str(&text).expect("the page is JSON");
    assert_eq!(encoded, recorded, "{name}: encoding gives the page back");
    document
}

#[test]
fn every_glance_item_not_served_decodes_and_encodes_back() {
    let document = round_trip("all-not-served.json");
    assert_eq!(document.readings.len(), 12);
    for reading in document.readings.iter() {
        assert_eq!(
            reading.outcome,
            Outcome::Absent(hv_contracts::operations::Absent {
                code: AbsentCode::NotServed,
                word: None,
            }),
            "{}",
            reading.id.as_str()
        );
    }
}

#[test]
fn a_mixed_page_decodes_each_kind_and_encodes_back() {
    let document = round_trip("mixed.json");
    let readings = document.readings.as_slice();
    let Outcome::Value(Value::Table(pools)) = &readings[0].outcome else {
        panic!("the pools are a table");
    };
    assert!(pools.more);
    assert_eq!(
        pools.rows[1][1],
        Cell::Absent(hv_contracts::operations::CellAbsent {
            absent: AbsentCode::NotMeasured,
        })
    );
    assert_eq!(readings[2].outcome, Outcome::Value(Value::Figure(12)));
    assert_eq!(
        readings[2]
            .scope
            .as_ref()
            .and_then(|s| s.node.as_ref())
            .map(|n| n.as_str()),
        Some("workstation")
    );
    let Outcome::Value(Value::State(level)) = &readings[3].outcome else {
        panic!("the level is a state");
    };
    assert_eq!(level.key.as_str(), "busy");
    assert_eq!(level.since_unix_ms, Some(1_794_999_990_000));
    assert_eq!(readings[3].stale_age_ms, Some(61_000));
}

#[test]
fn a_page_with_the_need_mark_each_observed_time_and_a_conversation_encodes_back() {
    // Through the bytes, so the check reads the members by their wire names.
    let document = round_trip("needs-and-age.json");
    let bytes = encode(&document).expect("encodes");
    let written: Json = serde_json::from_slice(&bytes).expect("JSON");
    let readings = written["readings"].as_array().expect("a list");
    assert_eq!(readings[0]["needs_person"], json!(true));
    assert_eq!(
        readings[0]["observed_at_unix_ms"],
        json!(1_794_999_995_000_u64)
    );
    assert_eq!(readings[0]["scope"]["conversation"], json!("s-7f3a"));
    assert!(
        readings[1].get("needs_person").is_none(),
        "no mark is no need"
    );
    assert_eq!(
        readings[1]["observed_at_unix_ms"],
        json!(1_794_999_930_000_u64)
    );
    assert!(readings[2].get("observed_at_unix_ms").is_none());
}

#[test]
fn a_reading_without_the_new_members_writes_neither() {
    let document = round_trip("all-not-served.json");
    let text = String::from_utf8(encode(&document).expect("encodes")).expect("UTF-8");
    assert!(!text.contains("needs_person"), "{text}");
    assert!(!text.contains("observed_at_unix_ms"), "{text}");
    assert!(!text.contains("conversation"), "{text}");
}

#[test]
fn a_page_with_titles_units_and_state_words_encodes_back() {
    // Through the bytes, so the check reads the members by their wire names.
    let document = round_trip("titles-units-words.json");
    let bytes = encode(&document).expect("encodes");
    let written: Json = serde_json::from_slice(&bytes).expect("JSON");
    let readings = written["readings"].as_array().expect("a list");
    assert_eq!(readings[0]["title"], json!("paid today"));
    assert_eq!(readings[0]["unit"], json!("micro_usd"));
    assert_eq!(readings[1]["value"]["word"], json!("held"));
    assert!(readings[1].get("unit").is_none(), "a state has no unit");
    assert_eq!(readings[2]["unit"], json!("centi_percent"));
    assert!(readings[2].get("title").is_none(), "no title is left out");
    assert_eq!(readings[3]["title"], json!("hosts"));
}

#[test]
fn a_figure_with_its_standing_encodes_back_by_the_four_words() {
    // OPS-FR-05: a figure that can be mistaken for a limit carries its
    // standing. Read by wire names, so the check holds whatever the type.
    let document = round_trip("standing.json");
    let written: Json = serde_json::from_slice(&encode(&document).expect("encodes")).expect("JSON");
    let words: Vec<&str> = written["readings"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|reading| reading["standing"].as_str().expect("a standing"))
        .collect();
    assert_eq!(
        words,
        [
            "measurement",
            "existing_target",
            "proposed_target",
            "adopted_limit"
        ]
    );
}

#[test]
fn a_standing_is_refused_beside_anything_but_a_figure_and_outside_its_four_words() {
    let base =
        |reading: Json| json!({"schema": SCHEMA, "read_at_unix_ms": 1, "readings": [reading]});
    for (case, document) in [
        (
            "beside a state",
            base(json!({"id": "a/b", "value": {"key": "ok"}, "standing": "measurement"})),
        ),
        (
            "beside absent",
            base(json!({"id": "a/b", "absent": {"code": "not_served"}, "standing": "measurement"})),
        ),
        (
            "a word outside the four",
            base(json!({"id": "a/b", "value": 1, "unit": "count", "standing": "estimate"})),
        ),
    ] {
        assert!(decode(&document.to_string()).is_err(), "{case} decoded");
    }
    // The same figure with a standing decodes: the refusals above are the
    // standing's own, not the figure's.
    let figure = base(json!({"id": "a/b", "value": 1, "unit": "count", "standing": "measurement"}));
    assert!(
        decode(&figure.to_string()).is_ok(),
        "a figure with its standing"
    );
}

#[test]
fn a_partial_beside_not_measured_encodes_back_with_its_unit() {
    // A sum that cannot be stated whole: absent not_measured, with the
    // counted part and the count left out, typed, never a figure (OPS-FR-03).
    let document = round_trip("partial.json");
    let written: Json = serde_json::from_slice(&encode(&document).expect("encodes")).expect("JSON");
    let reading = &written["readings"][0];
    assert_eq!(reading["absent"]["code"], json!("not_measured"));
    assert!(reading.get("value").is_none(), "a partial is never a value");
    assert_eq!(
        reading["partial"],
        json!({"counted": 4_129_999, "uncounted": 3})
    );
    assert_eq!(reading["unit"], json!("micro_usd"));
}

#[test]
fn a_partial_is_refused_beside_a_value_another_code_with_nothing_uncounted_or_no_unit() {
    let base =
        |reading: Json| json!({"schema": SCHEMA, "read_at_unix_ms": 1, "readings": [reading]});
    let partial = json!({"counted": 5, "uncounted": 1});
    for (case, document) in [
        (
            "beside a value",
            base(json!({"id": "a/b", "value": 5, "unit": "micro_usd", "partial": partial})),
        ),
        (
            "beside another absent code",
            base(
                json!({"id": "a/b", "absent": {"code": "no_reading"}, "unit": "micro_usd", "partial": partial}),
            ),
        ),
        (
            "with nothing uncounted",
            base(
                json!({"id": "a/b", "absent": {"code": "not_measured"}, "unit": "micro_usd", "partial": {"counted": 5, "uncounted": 0}}),
            ),
        ),
        (
            "with no unit",
            base(json!({"id": "a/b", "absent": {"code": "not_measured"}, "partial": partial})),
        ),
        (
            "a member added to a partial",
            base(
                json!({"id": "a/b", "absent": {"code": "not_measured"}, "unit": "micro_usd", "partial": {"counted": 5, "uncounted": 1, "sum": 6}}),
            ),
        ),
        (
            "a unit beside absent with no partial",
            base(json!({"id": "a/b", "absent": {"code": "not_measured"}, "unit": "micro_usd"})),
        ),
    ] {
        assert!(decode(&document.to_string()).is_err(), "{case} decoded");
    }
    let whole = base(
        json!({"id": "a/b", "absent": {"code": "not_measured"}, "unit": "micro_usd", "partial": partial}),
    );
    assert!(
        decode(&whole.to_string()).is_ok(),
        "a partial beside not_measured with its unit"
    );
}

#[test]
fn a_partial_stands_only_as_a_measurement() {
    // integration's word (23 November 2026, rocket-review's class C): an
    // "at least" sum is a measurement by its nature; a target or a limit
    // beside it is refused, never printed as if it were one.
    let base =
        |reading: Json| json!({"schema": SCHEMA, "read_at_unix_ms": 1, "readings": [reading]});
    for standing in ["existing_target", "proposed_target", "adopted_limit"] {
        let document = base(
            json!({"id": "a/b", "absent": {"code": "not_measured"}, "unit": "micro_usd", "standing": standing, "partial": {"counted": 5, "uncounted": 1}}),
        );
        assert!(
            decode(&document.to_string()).is_err(),
            "{standing} beside a partial decoded"
        );
    }
    let measured = base(
        json!({"id": "a/b", "absent": {"code": "not_measured"}, "unit": "micro_usd", "standing": "measurement", "partial": {"counted": 5, "uncounted": 1}}),
    );
    assert!(decode(&measured.to_string()).is_ok(), "a measured partial");
}

#[test]
fn a_reading_without_titles_units_or_words_writes_none() {
    // Read by wire names: an absent reading's own `word` is not a state's.
    for name in ["all-not-served.json", "mixed.json", "needs-and-age.json"] {
        let document = round_trip(name);
        let written: Json =
            serde_json::from_slice(&encode(&document).expect("encodes")).expect("JSON");
        for reading in written["readings"].as_array().expect("a list") {
            assert!(reading.get("title").is_none(), "{name}: {reading}");
            assert!(reading.get("unit").is_none(), "{name}: {reading}");
            assert!(reading.get("standing").is_none(), "{name}: {reading}");
            assert!(reading.get("partial").is_none(), "{name}: {reading}");
            if let Some(value) = reading.get("value").filter(|v| v.get("key").is_some()) {
                assert!(value.get("word").is_none(), "{name}: {reading}");
            }
        }
    }
}

#[test]
fn the_six_units_are_written_by_their_own_words_in_order() {
    let words: Vec<String> = Unit::ALL
        .iter()
        .map(|unit| {
            serde_json::to_value(unit)
                .expect("a word")
                .as_str()
                .expect("a string")
                .to_owned()
        })
        .collect();
    assert_eq!(
        words,
        [
            "count",
            "ms",
            "bytes",
            "micro_usd",
            "centi_percent",
            "tokens"
        ]
    );
    for unit in Unit::ALL {
        assert_eq!(
            serde_json::to_value(unit).expect("a word"),
            json!(unit.as_str())
        );
    }
}

#[test]
fn an_absent_code_outside_the_nine_is_refused() {
    assert!(decode(&page("refused-unknown-code.json")).is_err());
}

#[test]
fn a_reading_with_both_a_value_and_absent_is_refused() {
    assert!(decode(&page("refused-both-members.json")).is_err());
}

#[test]
fn a_reading_with_neither_a_value_nor_absent_is_refused() {
    assert!(decode(&page("refused-neither-member.json")).is_err());
}

#[test]
fn a_reading_with_a_member_the_form_does_not_know_is_refused() {
    assert!(decode(&page("refused-unknown-member.json")).is_err());
}

#[test]
fn a_document_over_the_byte_bound_is_refused_before_it_is_parsed() {
    // Not JSON at all: refused for its length, never parsed.
    let over = vec![b'x'; MAX_DOCUMENT_BYTES + 1];
    assert_eq!(
        decode_bytes(&over),
        Err(ReadingsError::TooLarge {
            len: MAX_DOCUMENT_BYTES + 1,
            max: MAX_DOCUMENT_BYTES,
        })
    );
    // A sound document within every list bound that encodes over the byte
    // bound is refused by the writer too.
    let row: Vec<Json> = (0..32).map(|_| json!("c".repeat(CELL_TEXT_MAX))).collect();
    let rows: Vec<Json> = (0..40).map(|_| json!(row)).collect();
    let big = json!({"schema": SCHEMA, "read_at_unix_ms": 1, "readings": [{"id": "a/b", "value": {"rows": rows}}]});
    let document: ReadingsDocument = serde_json::from_value(big).expect("within every list bound");
    assert!(matches!(
        encode(&document),
        Err(ReadingsError::TooLarge { .. })
    ));
}

#[test]
fn a_cell_over_its_short_text_bound_is_refused() {
    let cell = |text: String| json!({"schema": SCHEMA, "read_at_unix_ms": 1, "readings": [{"id": "a/b", "value": {"rows": [[text]]}}]});
    assert!(serde_json::from_value::<ReadingsDocument>(cell("c".repeat(CELL_TEXT_MAX))).is_ok());
    assert!(
        serde_json::from_value::<ReadingsDocument>(cell("c".repeat(CELL_TEXT_MAX + 1))).is_err()
    );
}

#[test]
fn a_list_over_its_bound_is_refused() {
    let text = page("refused-too-many.json");
    let recorded: Json = serde_json::from_str(&text).expect("the page is JSON");
    assert_eq!(
        recorded["readings"].as_array().map(Vec::len),
        Some(MAX_READINGS + 1),
        "the page is one reading over the bound"
    );
    assert!(decode(&text).is_err());
}

#[test]
fn what_the_form_keeps_closed_is_refused() {
    let base =
        |reading: Json| json!({"schema": SCHEMA, "read_at_unix_ms": 1, "readings": [reading]});
    let refused = [
        ("neither member", base(json!({"id": "a/b"}))),
        (
            "free JSON as a value",
            base(json!({"id": "a/b", "value": [1, 2]})),
        ),
        (
            "a fraction as a figure",
            base(json!({"id": "a/b", "value": 1.5})),
        ),
        (
            "a member added to a reading",
            base(json!({"id": "a/b", "value": 1, "label": "x"})),
        ),
        (
            "a member added to a state",
            base(json!({"id": "a/b", "value": {"key": "ok", "since": 1}})),
        ),
        (
            "a member added to absent",
            base(json!({"id": "a/b", "absent": {"code": "no_source", "why": "x"}})),
        ),
        (
            "an empty word",
            base(json!({"id": "a/b", "absent": {"code": "no_source", "word": ""}})),
        ),
        (
            "an id over its bound",
            base(json!({"id": "a".repeat(129), "value": 1})),
        ),
        (
            "a state with no key",
            base(json!({"id": "a/b", "value": {"reason": "x"}})),
        ),
        (
            "a cell of free JSON",
            base(json!({"id": "a/b", "value": {"rows": [[{"n": 1}]]}})),
        ),
        (
            "another schema id",
            json!({"schema": "hypervibe.operations-readings/2", "read_at_unix_ms": 1, "readings": []}),
        ),
        (
            "a member added to the document",
            json!({"schema": SCHEMA, "read_at_unix_ms": 1, "readings": [], "x": 1}),
        ),
        ("no schema", json!({"read_at_unix_ms": 1, "readings": []})),
        (
            "the need mark written as false",
            base(json!({"id": "a/b", "value": 1, "needs_person": false})),
        ),
        (
            "the need mark as a word",
            base(json!({"id": "a/b", "value": 1, "needs_person": "yes"})),
        ),
        (
            "an observed time below zero",
            base(json!({"id": "a/b", "value": 1, "observed_at_unix_ms": -1})),
        ),
        (
            "a conversation with a space",
            base(json!({"id": "a/b", "value": 1, "scope": {"conversation": "s 1"}})),
        ),
        (
            "a conversation over its bound",
            base(json!({"id": "a/b", "value": 1, "scope": {"conversation": "s".repeat(129)}})),
        ),
        (
            "a member added to a scope",
            base(json!({"id": "a/b", "value": 1, "scope": {"session": "s1"}})),
        ),
        (
            "a unit outside the six",
            base(json!({"id": "a/b", "value": 1, "unit": "furlongs"})),
        ),
        (
            "a unit as a number",
            base(json!({"id": "a/b", "value": 1, "unit": 100})),
        ),
        (
            "a unit beside a state",
            base(json!({"id": "a/b", "value": {"key": "ok"}, "unit": "count"})),
        ),
        (
            "a unit beside a table",
            base(json!({"id": "a/b", "value": {"rows": []}, "unit": "count"})),
        ),
        (
            "a unit beside absent",
            base(json!({"id": "a/b", "absent": {"code": "no_reading"}, "unit": "count"})),
        ),
        (
            "an empty title",
            base(json!({"id": "a/b", "value": 1, "title": ""})),
        ),
        (
            "a title over its bound",
            base(json!({"id": "a/b", "value": 1, "title": "t".repeat(257)})),
        ),
        (
            "a title with a control character",
            base(json!({"id": "a/b", "value": 1, "title": "a\u{1b}b"})),
        ),
        (
            "an empty state word",
            base(json!({"id": "a/b", "value": {"key": "ok", "word": ""}})),
        ),
        (
            "a state word over its bound",
            base(json!({"id": "a/b", "value": {"key": "ok", "word": "w".repeat(257)}})),
        ),
    ];
    // The detector reads a sound document first.
    assert!(
        serde_json::from_value::<ReadingsDocument>(base(json!({"id": "a/b", "value": 1}))).is_ok()
    );
    for (name, value) in refused {
        assert!(
            serde_json::from_value::<ReadingsDocument>(value).is_err(),
            "{name} must be refused"
        );
    }
}

#[test]
fn the_document_is_written_with_its_schema_id_first() {
    let document = round_trip("all-not-served.json");
    let text = String::from_utf8(encode(&document).expect("encodes")).expect("UTF-8");
    assert!(
        text.starts_with(&format!("{{\"schema\":\"{SCHEMA}\"")),
        "{text}"
    );
}

// The schema export: `schema/operations/` is exactly what
// `operations::schema::document` renders. `HV_SCHEMA_BLESS=1` rewrites it;
// `HV_SCHEMA_OUT=<dir>` also writes a copy under `<dir>/operations/` (a
// buildctl job artifact, since a managed job cannot write the source tree).

fn export_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("schema/operations")
}

fn write_export(dir: &std::path::Path, text: &str) {
    fs::create_dir_all(dir).expect("create the operations export directory");
    fs::write(dir.join(schema::FILE_NAME), text).expect("write the operations schema");
}

#[test]
fn checked_in_operations_export_matches_the_generated_schema() {
    let dir = export_dir();
    let expected = render(&schema::document());
    let path = dir.join(schema::FILE_NAME);
    if std::env::var_os("HV_SCHEMA_BLESS").is_some() {
        write_export(&dir, &expected);
    }
    if let Some(out) = std::env::var_os("HV_SCHEMA_OUT") {
        write_export(&PathBuf::from(out).join("operations"), &expected);
    }
    let found = fs::read_to_string(path)
        .expect("operations schema missing; bless with HV_SCHEMA_BLESS=1 in a managed job");
    assert_eq!(
        found, expected,
        "operations schema drift; bless with HV_SCHEMA_BLESS=1 in a managed job"
    );
    let mut names: Vec<_> = fs::read_dir(&dir)
        .expect("read the export directory")
        .map(|entry| entry.expect("schema entry").file_name())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [std::ffi::OsString::from(schema::FILE_NAME)],
        "stale operations schema files"
    );
}

/// The keywords the lanes2 subset allows (as `schema_subset.rs` lists them).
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

fn keywords_in_subset(schema: &Json, path: &str, problems: &mut Vec<String>) {
    let Json::Object(map) = schema else {
        return;
    };
    for (key, value) in map {
        if !ALLOWED.contains(&key.as_str()) {
            problems.push(format!("{path}: `{key}`"));
        }
        match key.as_str() {
            "properties" => {
                if let Json::Object(members) = value {
                    for (name, member) in members {
                        keywords_in_subset(member, &format!("{path}.{name}"), problems);
                    }
                }
            }
            "oneOf" => {
                if let Json::Array(options) = value {
                    for (index, option) in options.iter().enumerate() {
                        keywords_in_subset(option, &format!("{path}|{index}"), problems);
                    }
                }
            }
            "items" => keywords_in_subset(value, &format!("{path}[]"), problems),
            _ => {}
        }
    }
}

#[test]
fn the_schema_names_its_dialect_stays_in_the_subset_and_names_the_nine_codes() {
    let document = schema::document();
    assert_eq!(document["$schema"], json!(DIALECT));
    assert_eq!(document["$id"], json!(schema::FILE_NAME));
    assert_eq!(document["additionalProperties"], json!(false));
    assert_eq!(document["properties"]["schema"]["const"], json!(SCHEMA));
    let mut problems = Vec::new();
    keywords_in_subset(&document, "$", &mut problems);
    assert!(problems.is_empty(), "outside the subset: {problems:?}");
    // The code list the schema names is the one the decoder takes.
    let words: Vec<Json> = AbsentCode::ALL
        .iter()
        .map(|code| serde_json::to_value(code).expect("a word"))
        .collect();
    assert_eq!(words.len(), 9);
    // Two branches name `absent`: the general one, whose code is any of the
    // nine, and the partial's, whose code is `not_measured` alone.
    let branches = document["properties"]["readings"]["items"]["oneOf"]
        .as_array()
        .expect("the reading's branches");
    let absent: Vec<&Json> = branches
        .iter()
        .filter(|branch| branch["properties"].get("absent").is_some())
        .collect();
    assert_eq!(
        absent.len(),
        2,
        "the general absent branch and the partial's"
    );
    let general: Vec<&&Json> = absent
        .iter()
        .filter(|branch| branch["properties"].get("partial").is_none())
        .collect();
    assert_eq!(general.len(), 1, "one general absent branch");
    assert_eq!(
        general[0]["properties"]["absent"]["properties"]["code"]["enum"],
        json!(words)
    );
    let partial: Vec<&&Json> = absent
        .iter()
        .filter(|branch| branch["properties"].get("partial").is_some())
        .collect();
    assert_eq!(partial.len(), 1, "one partial branch");
    assert_eq!(
        partial[0]["properties"]["absent"]["properties"]["code"]["const"],
        json!("not_measured")
    );
    assert_eq!(
        partial[0]["required"],
        json!(["id", "absent", "unit", "partial"]),
        "a partial carries its unit"
    );
    for word in &words {
        let page = json!({"schema": SCHEMA, "read_at_unix_ms": 1, "readings": [{"id": "a/b", "absent": {"code": word}}]});
        assert!(
            serde_json::from_value::<ReadingsDocument>(page).is_ok(),
            "{word} decodes"
        );
    }
}

#[test]
fn a_failure_to_write_is_an_encode_error_never_a_decode_error() {
    let encode_word = ReadingsError::Encode {
        detail: "x".to_owned(),
    }
    .to_string();
    assert!(
        encode_word.contains("could not be encoded"),
        "{encode_word}"
    );
}
