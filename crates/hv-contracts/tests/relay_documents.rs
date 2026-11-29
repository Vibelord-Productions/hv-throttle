//! The two relay documents (`hypervibe.settings-relay/1` and
//! `hypervibe.sessions-relay/1`): hypervibe-service's member lists of 23
//! November 2026, as rocket-review's pre-read and the coordinator's ruling
//! left them. A paired phone reads them through the relay road. Each case
//! names the rule it holds.

use hv_contracts::relay_documents::*;
use serde_json::{Value, json};

fn settings_row(extra: Value) -> Value {
    let mut row = json!({
        "key": "lanes.tile.min_width",
        "scope": "account",
        "revision": 3,
        "applies": {"to": "session", "at": "hot"}
    });
    for (k, v) in extra.as_object().expect("an object") {
        row[k] = v.clone();
    }
    row
}

fn settings(rows: Vec<Value>) -> Value {
    json!({"schema": "hypervibe.settings-relay/1", "revision": 9, "stored_layers": "read", "settings": rows})
}

fn decodes_settings(doc: &Value) -> Result<SettingsRelayDocument, String> {
    serde_json::from_value(doc.clone()).map_err(|e| e.to_string())
}

fn round_trips_settings(what: &str, doc: Value) {
    let read = decodes_settings(&doc).unwrap_or_else(|e| panic!("{what}: refused: {e}"));
    assert_eq!(
        serde_json::to_value(read).expect("encode"),
        doc,
        "{what}: re-encodes to the same value"
    );
}

fn refused_settings(what: &str, doc: Value) {
    assert!(
        decodes_settings(&doc).is_err(),
        "{what}: OBSERVED decoded; EXPECTED refused"
    );
}

#[test]
fn rs_a_value_of_one_of_the_four_kinds_crosses_and_null_is_a_value() {
    for value in [
        json!(true),
        json!(12),
        json!(0.5),
        json!("compact"),
        Value::Null,
    ] {
        round_trips_settings(
            &format!("value {value}"),
            settings(vec![settings_row(json!({"value": value}))]),
        );
    }
}

#[test]
fn rs_an_exec_only_and_a_terminal_view_key_say_so() {
    round_trips_settings(
        "read by hyper exec alone",
        settings(vec![settings_row(
            json!({"value": "default", "applies": {"to": "exec_runs", "at": "start"}}),
        )]),
    );
    round_trips_settings(
        "read by the terminal's view alone",
        settings(vec![settings_row(
            json!({"value": 50, "applies": {"to": "terminal_view", "at": "hot"}}),
        )]),
    );
}

#[test]
fn rs_a_key_no_run_reads_yet_says_so() {
    round_trips_settings(
        "not applied to runs yet",
        settings(vec![settings_row(
            json!({"value": 4096, "applies": {"to": "not_yet", "at": "start"}}),
        )]),
    );
}

#[test]
fn rs_a_held_back_row_names_why_and_how_long() {
    round_trips_settings(
        "held back for its kind",
        settings(vec![settings_row(
            json!({"held_back": "kind", "value_bytes": 40}),
        )]),
    );
    round_trips_settings(
        "held back for its size",
        settings(vec![settings_row(
            json!({"held_back": "size", "value_bytes": 300}),
        )]),
    );
}

#[test]
fn rs_an_array_or_object_value_never_crosses() {
    refused_settings(
        "an array value",
        settings(vec![settings_row(json!({"value": ["/home/me/keys"]}))]),
    );
    refused_settings(
        "an object value",
        settings(vec![settings_row(
            json!({"value": {"url": "https://push.example/topic"}}),
        )]),
    );
}

#[test]
fn rs_a_value_past_256_bytes_never_crosses() {
    let long = "x".repeat(RELAY_VALUE_MAX_BYTES);
    refused_settings(
        "a 258-byte string value",
        settings(vec![settings_row(json!({"value": long}))]),
    );
    refused_settings(
        "a size hold for a value that fits",
        settings(vec![settings_row(
            json!({"held_back": "size", "value_bytes": 10}),
        )]),
    );
}

#[test]
fn rs_a_row_carries_exactly_one_form() {
    refused_settings("neither form", settings(vec![settings_row(json!({}))]));
    refused_settings(
        "both forms",
        settings(vec![settings_row(
            json!({"value": 1, "held_back": "kind", "value_bytes": 1}),
        )]),
    );
    refused_settings(
        "held_back without value_bytes",
        settings(vec![settings_row(json!({"held_back": "kind"}))]),
    );
    refused_settings(
        "value_bytes without held_back",
        settings(vec![settings_row(json!({"value_bytes": 3}))]),
    );
    refused_settings(
        "an unknown held_back word",
        settings(vec![settings_row(
            json!({"held_back": "secret", "value_bytes": 3}),
        )]),
    );
}

#[test]
fn rs_the_settings_document_is_closed_and_in_key_order() {
    let a = settings_row(json!({"value": 1}));
    let mut b = settings_row(json!({"value": 2}));
    b["key"] = json!("lanes.tile.max_width");
    refused_settings("keys out of order", settings(vec![a.clone(), b.clone()]));
    refused_settings("a key twice", settings(vec![a.clone(), a.clone()]));
    let mut other = settings(vec![a.clone()]);
    other["schema"] = json!("hypervibe.settings/1");
    refused_settings("another schema word", other);
    let mut extra = settings(vec![a.clone()]);
    extra["workspace"] = json!("ws-1");
    refused_settings("a workspace member", extra);
    refused_settings(
        "a not_used member on a row",
        settings(vec![settings_row(json!({"value": 1, "not_used": []}))]),
    );
    refused_settings(
        "an unknown applies word",
        settings(vec![settings_row(
            json!({"value": 1, "applies": {"to": "runs", "at": "later"}}),
        )]),
    );
    round_trips_settings("keys in order", settings(vec![b, a]));
}

fn sessions_row(extra: Value) -> Value {
    let mut row = json!({"session": "rk_01JC3X9V8Q7M5N4P2R1T0W6YZA", "registered_at_unix_ms": 1_795_000_000_000u64});
    for (k, v) in extra.as_object().expect("an object") {
        row[k] = v.clone();
    }
    row
}

fn sessions(rows: Vec<Value>, labels: Vec<&str>) -> Value {
    json!({"schema": "hypervibe.sessions-relay/1", "observed_at_unix_ms": 1_795_000_100_000u64, "project_name_max_chars": 64, "rows": rows, "labels": labels})
}

fn decodes_sessions(doc: &Value) -> Result<SessionsRelayDocument, String> {
    serde_json::from_value(doc.clone()).map_err(|e| e.to_string())
}

#[test]
fn rs_a_sessions_page_round_trips_without_a_workspace_root() {
    let doc = sessions(
        vec![sessions_row(json!({
            "name": "Harbor", "attention": {"state": "none"}, "alias": "h1", "observed": "turn_completed",
            "last_observed_unix_ms": 1_795_000_050_000u64, "project": "Docs", "revision": 2
        }))],
        vec!["Docs", "Harbor"],
    );
    let read = decodes_sessions(&doc).unwrap_or_else(|e| panic!("refused: {e}"));
    assert_eq!(serde_json::to_value(read).expect("encode"), doc);
}

#[test]
fn rs_a_sessions_row_never_holds_a_workspace_root() {
    let doc = sessions(
        vec![sessions_row(json!({"workspace_root": "/home/me/project"}))],
        vec![],
    );
    assert!(
        decodes_sessions(&doc).is_err(),
        "OBSERVED a workspace root decoded; EXPECTED refused"
    );
}

#[test]
fn rs_the_sessions_document_is_closed() {
    let mut other = sessions(vec![], vec![]);
    other["schema"] = json!("hypervibe.sessions/1");
    assert!(decodes_sessions(&other).is_err(), "another schema word");
    let mut wide = sessions(vec![], vec![]);
    wide["project_name_max_chars"] = json!(65);
    assert!(decodes_sessions(&wide).is_err(), "another project bound");
    let mut cut_false = sessions(vec![], vec![]);
    cut_false["labels_cut"] = json!(false);
    assert!(decodes_sessions(&cut_false).is_err(), "labels_cut false");
    assert!(
        decodes_sessions(&sessions(vec![], vec!["b", "a"])).is_err(),
        "labels out of code-point order"
    );
    let mut null_name = sessions(vec![sessions_row(json!({"name": null}))], vec![]);
    null_name["rows"][0]["name"] = Value::Null;
    assert!(decodes_sessions(&null_name).is_err(), "a present null");
}

#[test]
fn rs_the_media_types_and_schema_words_are_pinned() {
    assert_eq!(SETTINGS_RELAY_SCHEMA, "hypervibe.settings-relay/1");
    assert_eq!(
        SETTINGS_RELAY_MEDIA_TYPE,
        "application/vnd.hypervibe.settings-relay.v1+json"
    );
    assert_eq!(SESSIONS_RELAY_SCHEMA, "hypervibe.sessions-relay/1");
    assert_eq!(
        SESSIONS_RELAY_MEDIA_TYPE,
        "application/vnd.hypervibe.sessions-relay.v1+json"
    );
    assert_eq!(RELAY_VALUE_MAX_BYTES, 256);
    assert_eq!(RELAY_ANSWER_MAX_BYTES, 61_440);
}
