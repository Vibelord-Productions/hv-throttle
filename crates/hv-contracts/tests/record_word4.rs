//! Row 5a-7, the conversation record's word 4: the readers of the one
//! revision (integration's list, lanes/wave5/record-revision-first-list-
//! integration-20261121.md). Each new member decodes and re-encodes to the
//! same value; each old form, written before word 4, still decodes and
//! re-encodes unchanged, with no new member; and each new closed word and
//! bound refuses what it does not name. No writer writes a new member yet:
//! these are the readers, first.
#![cfg(feature = "conv-rocket-app")]

mod common;

use hv_contracts::conversation::rocket_app::*;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn digest_text(nibble: char) -> String {
    format!("sha256:{}", nibble.to_string().repeat(64))
}

/// Decode `value` as a `T` and encode it again: the value it encodes to, or
/// the decoder's refusal.
fn round_trip<T: Serialize + DeserializeOwned>(value: &Value) -> Result<Value, String> {
    let decoded: T = serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
    serde_json::to_value(&decoded).map_err(|e| e.to_string())
}

fn assert_round_trip<T: Serialize + DeserializeOwned>(what: &str, value: Value) {
    match round_trip::<T>(&value) {
        Ok(back) => assert_eq!(back, value, "{what}: re-encodes to the same value"),
        Err(refusal) => panic!("{what}: refused by the reader: {refusal}"),
    }
}

fn assert_refused<T: Serialize + DeserializeOwned>(what: &str, value: Value) {
    assert!(
        round_trip::<T>(&value).is_err(),
        "{what}: the reader must refuse it"
    );
}

fn tool_value() -> Value {
    let ItemBody::Tool(tool) = common::tool() else {
        panic!("the tool fixture is a tool body")
    };
    serde_json::to_value(tool).expect("encode the tool body")
}

fn message_value() -> Value {
    let ItemBody::Message(message) = common::message(MessageRole::You, Some("see the file")) else {
        panic!("the message fixture is a message body")
    };
    serde_json::to_value(message).expect("encode the message body")
}

fn result_card_value() -> Value {
    let ItemBody::Result(card) = common::result_card(6, None) else {
        panic!("the result fixture is a result card")
    };
    serde_json::to_value(card).expect("encode the result card")
}

fn result_request_value() -> Value {
    serde_json::to_value(common::result_request(common::pass())).expect("encode the request")
}

fn upload(n: u32) -> Value {
    json!({
        "id": format!("up-{n}"),
        "name": format!("u-{n:04}.png"),
        "media_type": "image/png",
        "bytes": 42 + u64::from(n),
        "sha256": SHA
    })
}

fn instructions() -> Value {
    json!({
        "composed": digest_text('a'),
        "sources": [
            {"source": "personal", "name": "personal",
             "state": {"kind": "applied", "body": {"digest": digest_text('b'), "revision": 3}}},
            {"source": "folder", "name": "AGENTS.md",
             "state": {"kind": "applied", "body": {"digest": digest_text('c'), "revision": null}}},
            {"source": "folder", "name": "docs/AGENTS.md",
             "state": {"kind": "not_applied", "body": {"reason": "no_yes"}}},
            {"source": "package", "name": "pkg-review",
             "state": {"kind": "not_applied", "body": {"reason": "declared_only"}}},
            {"source": "personal", "name": "personal-old",
             "state": {"kind": "off", "body": {}}},
            {"source": "package", "name": "pkg-none",
             "state": {"kind": "none", "body": {}}}
        ]
    })
}

#[test]
fn w4_turn_instructions_round_trip() {
    assert_round_trip::<TurnInstructions>("a turn's instructions record", instructions());
    for reason in [
        "no_yes",
        "untrusted",
        "undecided",
        "over_bound",
        "unreadable",
        "declared_only",
        "not_offered",
    ] {
        let value = json!({
            "composed": digest_text('d'),
            "sources": [{"source": "folder", "name": "AGENTS.md",
                         "state": {"kind": "not_applied", "body": {"reason": reason}}}]
        });
        assert_round_trip::<TurnInstructions>(reason, value);
    }
}

#[test]
fn w4_result_request_new_members_round_trip() {
    let mut value = result_request_value();
    value["commission"] = json!("commission-7");
    value["task"] = json!("task-3");
    value["instructions"] = instructions();
    value["elapsed_ms"] = json!(91_000);
    assert_round_trip::<ResultRequest>("a result request with word 4's members", value);
}

#[test]
fn w4_result_card_recorded_round_trip() {
    for recorded in [
        json!({"kind": "accepted", "body": {}}),
        json!({"kind": "rejected", "body": {"category": "incorrect"}}),
        json!({"kind": "rejected_with_revision",
               "body": {"category": "needs_revision", "revision": "commission-8"}}),
        json!({"kind": "refused", "body": {"code": "already_decided"}}),
        json!({"kind": "no_decision", "body": {}}),
    ] {
        let mut value = result_card_value();
        value["recorded"] = recorded.clone();
        assert_round_trip::<ResultCard>(&recorded.to_string(), value);
    }
}

#[test]
fn w4_result_cost_unknown_reason_round_trip() {
    for reason in [
        "call_not_completed",
        "usage_not_reported",
        "rate_not_listed",
        "amount_out_of_range",
        "no_usage_fact",
    ] {
        let value = json!({"kind": "unknown", "body": {"reason": reason}});
        assert_round_trip::<ResultCost>(reason, value);
    }
}

#[test]
fn w4_tool_origin_and_operation_round_trip() {
    let mut value = tool_value();
    value["origin"] = json!({"kind": "package",
                             "body": {"package": "dev.hypervibe.review", "generation": digest_text('e')}});
    value["operation"] = json!("read");
    assert_round_trip::<ToolBody>("a package's read tool", value);

    let mut value = tool_value();
    value["origin"] = json!({"kind": "built_in", "body": {}});
    value["operation"] = json!("search");
    assert_round_trip::<ToolBody>("a built-in search tool", value);
}

#[test]
fn w4_message_attachments_round_trip() {
    let mut value = message_value();
    value["attachments"] = json!([upload(1), upload(2)]);
    assert_round_trip::<MessageBody>("a message with two attachments", value);

    let mut value = message_value();
    value["attachments"] = Value::Array((1..=32).map(upload).collect());
    assert_round_trip::<MessageBody>("a message with 32 attachments", value);
}

#[test]
fn w4_turn_state_cancelled_round_trip() {
    let mut value = serde_json::to_value(common::turn_interrupted()).expect("encode the turn");
    value["state"] = json!("cancelled");
    assert_round_trip::<Turn>("a turn ended on request", value);
}

#[test]
fn w4_result_receiver_unknown_refused_for_a_writer() {
    let mut request = common::result_request(common::pass());
    request.receiver = None;
    assert!(
        request.check_written().is_err(),
        "a writer never writes a Result card with no receiver"
    );
    let named = common::result_request(common::pass());
    assert!(named.check_written().is_ok(), "a card with its receiver");
    let mut value = result_request_value();
    value["receiver"] = Value::Null;
    assert_round_trip::<ResultRequest>("an old record with no receiver still reads", value);
}

#[test]
fn w4_old_forms_decode_and_reencode_unchanged() {
    let tool = tool_value();
    for member in ["origin", "operation"] {
        assert!(
            tool.get(member).is_none(),
            "an old tool body has no {member}"
        );
    }
    assert_round_trip::<ToolBody>("an old tool body", tool);

    let message = message_value();
    assert!(
        message.get("attachments").is_none(),
        "no attachments member"
    );
    assert_round_trip::<MessageBody>("an old message body", message);

    let card = result_card_value();
    assert!(card.get("recorded").is_none(), "no recorded member");
    for member in ["commission", "task", "instructions", "elapsed_ms"] {
        assert!(card["result"].get(member).is_none(), "no {member}");
    }
    assert_round_trip::<ResultCard>("an old result card", card);

    assert_round_trip::<ResultCost>(
        "an old unknown cost",
        json!({"kind": "unknown", "body": {}}),
    );
    assert_round_trip::<ResultCost>("a pending cost", json!({"kind": "pending", "body": {}}));
    assert_round_trip::<Turn>(
        "an interrupted turn",
        serde_json::to_value(common::turn_interrupted()).expect("encode the turn"),
    );
}

#[test]
fn w4_unknown_operation_word_refused() {
    let mut value = tool_value();
    value["operation"] = json!("write");
    assert_refused::<ToolBody>("an operation word this build does not name", value);
}

#[test]
fn w4_thirty_three_attachments_refused() {
    let mut value = message_value();
    value["attachments"] = Value::Array((1..=33).map(upload).collect());
    assert_refused::<MessageBody>("33 attachments", value);
}

#[test]
fn w4_unknown_cost_reason_word_refused() {
    assert_refused::<ResultCost>(
        "a cost reason this build does not name",
        json!({"kind": "unknown", "body": {"reason": "guessed"}}),
    );
    assert_refused::<ResultCost>(
        "a reason on a pending cost",
        json!({"kind": "pending", "body": {"reason": "pending"}}),
    );
}

#[test]
fn w4_null_recorded_refused() {
    let mut value = result_card_value();
    value["recorded"] = Value::Null;
    assert_refused::<ResultCard>("a recorded member written as null", value);
}

// ---------------------------------------------------------------------------
// The shared fixture set of word 4's absent-only table (the coordinator's
// decision of 21 November 2026, points (2) and (4); rocket-review's E3). For
// each row of `word4::ABSENT_ONLY_MEMBERS`, the files under
// `tests/fixtures/rocket.app/word4/` are whole instances of the row's type:
// `<row>.absent.json` (the form written before word 4), `<row>.present.<n>.json`
// (each a member value; together they take every new tagged alternative),
// `<row>.null.json` (refused) and, where an empty value would mean "none",
// `<row>.empty.json` (refused). The Rust reader, the page's codec and the
// Swift codec read the same files. `HV_WORD4_FIXTURES_BLESS=1` writes them
// from the values below through the standard refresh; they are never edited
// by hand.

use hv_contracts::conversation::rocket_app::word4::{ABSENT_ONLY_MEMBERS, AbsentOnlyMember};
use hv_contracts::ports::inference::{Part, PromptRole};

/// The fixture folder.
fn word4_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rocket.app/word4")
}

/// A row's file stem: the type in snake case, then the member.
fn row_id(row: &AbsentOnlyMember) -> String {
    let mut stem = String::new();
    for (index, c) in row.type_name.replace("::", "").chars().enumerate() {
        if c.is_ascii_uppercase() {
            if index > 0 {
                stem.push('_');
            }
            stem.push(c.to_ascii_lowercase());
        } else {
            stem.push(c);
        }
    }
    format!("{stem}.{}", row.member)
}

/// Decode `text` as the row's type and encode it again, compact: the bytes,
/// or the decoder's refusal. A row of a new type needs its arm here; a new row
/// of a listed type needs none.
fn reencode(type_name: &str, text: &str) -> Result<String, String> {
    fn again<T: Serialize + DeserializeOwned>(text: &str) -> Result<String, String> {
        let decoded: T = serde_json::from_str(text).map_err(|e| e.to_string())?;
        serde_json::to_string(&decoded).map_err(|e| e.to_string())
    }
    match type_name {
        "ResultRequest" => again::<ResultRequest>(text),
        "ResultCost" => again::<ResultCost>(text),
        "ResultCard" => again::<ResultCard>(text),
        "ToolBody" => again::<ToolBody>(text),
        "MessageBody" => again::<MessageBody>(text),
        "PromptRole::Tool" => again::<PromptRole>(text),
        "Part::ToolResult" => again::<Part>(text),
        other => panic!("no decoder arm for {other}"),
    }
}

/// What [`row_instances`] gives for a row.
type RowInstances = (Value, &'static str, Vec<Value>, Option<Value>);

/// A row's instances: the form before word 4, the JSON pointer of the object
/// that holds the member inside it, the member's present values, and the
/// member's empty value where an empty value would mean "none".
fn row_instances(row: &AbsentOnlyMember) -> RowInstances {
    let digest = |nibble: char| format!("sha256:{}", nibble.to_string().repeat(64));
    match (row.type_name, row.member) {
        ("ResultRequest", member) => {
            let present = match member {
                "commission" => vec![json!("commission-7")],
                "task" => vec![json!("task-3")],
                "instructions" => vec![instructions()],
                "elapsed_ms" => vec![json!(91_000), json!(0)],
                other => panic!("no values for ResultRequest.{other}"),
            };
            (result_request_value(), "", present, None)
        }
        ("ResultCost", "reason") => (
            json!({"kind": "unknown", "body": {}}),
            "/body",
            vec![
                json!("call_not_completed"),
                json!("usage_not_reported"),
                json!("rate_not_listed"),
                json!("amount_out_of_range"),
            ],
            None,
        ),
        ("ResultCard", "recorded") => (
            result_card_value(),
            "",
            vec![
                json!({"kind": "accepted", "body": {}}),
                json!({"kind": "rejected", "body": {"category": "incorrect"}}),
                json!({"kind": "rejected_with_revision",
                       "body": {"category": "needs_revision", "revision": "commission-8"}}),
                json!({"kind": "refused", "body": {"code": "already_decided"}}),
                json!({"kind": "no_decision", "body": {}}),
            ],
            None,
        ),
        ("ToolBody", "origin") => (
            tool_value(),
            "",
            vec![
                json!({"kind": "built_in", "body": {}}),
                json!({"kind": "package",
                       "body": {"package": "dev.hypervibe.review", "generation": digest('e')}}),
            ],
            None,
        ),
        ("ToolBody", "operation") => (tool_value(), "", vec![json!("read"), json!("search")], None),
        ("MessageBody", "attachments") => (
            message_value(),
            "",
            vec![json!([upload(1)]), json!([upload(1), upload(2)])],
            Some(json!([])),
        ),
        ("PromptRole::Tool", "is_error") => (
            json!({"tool": {"call_id": "call-1"}}),
            "/tool",
            vec![json!(true)],
            Some(json!(false)),
        ),
        ("Part::ToolResult", "is_error") => (
            json!({"tool_result": {"call_id": "call-1", "content": "not run"}}),
            "/tool_result",
            vec![json!(true)],
            Some(json!(false)),
        ),
        (type_name, member) => panic!("no instances for {type_name}.{member}: add them"),
    }
}

/// `base` with `member` set to `value` in the object at `pointer`.
fn with_member(base: &Value, pointer: &str, member: &str, value: Value) -> Value {
    let mut out = base.clone();
    out.pointer_mut(pointer)
        .and_then(Value::as_object_mut)
        .unwrap_or_else(|| panic!("no object at {pointer:?}"))
        .insert(member.to_owned(), value);
    out
}

/// Every file of the fixture set, by name, with its bytes: what the bless
/// writes, and what the check reads.
fn word4_fixture_files() -> Vec<(String, String)> {
    let mut files = Vec::new();
    for row in ABSENT_ONLY_MEMBERS {
        let id = row_id(row);
        let (absent, pointer, present, empty) = row_instances(row);
        let absent_text = serde_json::to_string(&absent).expect("encode");
        let absent_bytes =
            reencode(row.type_name, &absent_text).unwrap_or_else(|e| panic!("{id} absent: {e}"));
        files.push((format!("{id}.absent.json"), absent_bytes));
        for (n, value) in present.iter().enumerate() {
            let text =
                serde_json::to_string(&with_member(&absent, pointer, row.member, value.clone()))
                    .expect("encode");
            let bytes = reencode(row.type_name, &text)
                .unwrap_or_else(|e| panic!("{id} present {}: {e}", n + 1));
            files.push((format!("{id}.present.{}.json", n + 1), bytes));
        }
        let null = with_member(&absent, pointer, row.member, Value::Null);
        files.push((
            format!("{id}.null.json"),
            serde_json::to_string(&null).expect("encode"),
        ));
        if let Some(empty) = empty {
            let empty = with_member(&absent, pointer, row.member, empty);
            files.push((
                format!("{id}.empty.json"),
                serde_json::to_string(&empty).expect("encode"),
            ));
        }
    }
    files
}

/// The bless: `HV_WORD4_FIXTURES_BLESS=1` writes the fixture set.
#[test]
fn w4_fixtures_bless() {
    if std::env::var_os("HV_WORD4_FIXTURES_BLESS").is_none() {
        return;
    }
    let dir = word4_dir();
    std::fs::create_dir_all(&dir).expect("the fixture folder");
    for (name, bytes) in word4_fixture_files() {
        std::fs::write(dir.join(&name), format!("{bytes}\n")).expect("write a fixture");
    }
}

/// One test walks the table: for every row, the form before word 4 decodes
/// and re-encodes to its own bytes; every present form decodes and re-encodes
/// to its own bytes; `null` is refused; an empty value that would mean
/// "none" is refused. The committed files are the ones the bless writes.
#[test]
fn w4_every_listed_member_reads_absent_and_present_and_refuses_null() {
    let dir = word4_dir();
    let mut failures = Vec::new();
    for (name, expected) in word4_fixture_files() {
        let path = dir.join(&name);
        let Ok(committed) = std::fs::read_to_string(&path) else {
            failures.push(format!(
                "{name}: missing (bless with HV_WORD4_FIXTURES_BLESS=1)"
            ));
            continue;
        };
        let committed = committed
            .strip_suffix('\n')
            .unwrap_or(&committed)
            .to_owned();
        if committed != expected {
            failures.push(format!("{name}: differs from what the bless writes"));
        }
        let row = ABSENT_ONLY_MEMBERS
            .iter()
            .find(|row| name.starts_with(&format!("{}.", row_id(row))))
            .expect("the file's row");
        let refused = name.ends_with(".null.json") || name.ends_with(".empty.json");
        match (reencode(row.type_name, &committed), refused) {
            (Ok(bytes), false) if bytes == committed => {}
            (Ok(bytes), false) => failures.push(format!("{name}: re-encodes to {bytes}")),
            (Err(e), false) => failures.push(format!("{name}: refused: {e}")),
            (Ok(_), true) => failures.push(format!("{name}: must be refused")),
            (Err(_), true) => {}
        }
    }
    let rows_with_files = ABSENT_ONLY_MEMBERS
        .iter()
        .filter(|row| dir.join(format!("{}.absent.json", row_id(row))).exists())
        .count();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(
        rows_with_files,
        ABSENT_ONLY_MEMBERS.len(),
        "every row has its files"
    );
}
