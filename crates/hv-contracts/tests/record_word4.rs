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
