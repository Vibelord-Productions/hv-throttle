//! The record word of VIBE-3724 and VIBE-3726 (integration's form,
//! lanes/integration/hyper-tool-permission-answer-words-form-20261123.md,
//! with its Amendments 1 to 6): the readers, first. Each new value and member
//! decodes and re-encodes to the same value; each closed word and bound
//! refuses what it does not name. No writer writes any of them yet.
#![cfg(feature = "conv-rocket-app")]

mod common;

use hv_contracts::conversation::rocket_app::*;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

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

fn with(mut value: Value, member: &str, member_value: Value) -> Value {
    value
        .as_object_mut()
        .expect("an object")
        .insert(member.into(), member_value);
    value
}

fn approval_request() -> Value {
    let request = common::server_requests()
        .into_iter()
        .find(|r| matches!(r.payload, ServerRequestPayload::ApprovalCommand(_)))
        .expect("a command approval request");
    serde_json::to_value(request).expect("encode the request")
}

/// A command approval with no recommended answer and no fallback, so only the
/// offered set's own check stands between a set without allow_once or deny and
/// the reader (the decision fields' check reads a named answer from the set).
fn bare_approval_request() -> Value {
    with(
        approval_request(),
        "decision",
        json!({"recommended": null, "effect": null, "blocks": null, "undoable": null, "expires_at_unix_ms": null, "fallback": null}),
    )
}

fn result_request() -> Value {
    let request = common::server_requests()
        .into_iter()
        .find(|r| matches!(r.payload, ServerRequestPayload::Result(_)))
        .expect("a result request");
    serde_json::to_value(request).expect("encode the request")
}

fn tool_value() -> Value {
    let ItemBody::Tool(tool) = common::tool() else {
        panic!("a tool body")
    };
    serde_json::to_value(tool).expect("encode the tool body")
}

fn approval_value() -> Value {
    let ItemBody::Approval(approval) = common::approval(None) else {
        panic!("an approval body")
    };
    serde_json::to_value(approval).expect("encode the approval body")
}

fn message_value(role: MessageRole) -> Value {
    let ItemBody::Message(message) = common::message(role, Some("done")) else {
        panic!("a message body")
    };
    serde_json::to_value(message).expect("encode the message body")
}

fn item_value() -> Value {
    serde_json::to_value(common::item(3, ItemStatus::Completed, common::tool()))
        .expect("encode the item")
}

#[test]
fn aw_the_two_new_answers_decode() {
    for word in ["allow_tool", "allow_all_tools"] {
        assert_round_trip::<ApprovalDecision>(word, json!(word));
    }
}

#[test]
fn aw_the_work_record_names_the_new_answers() {
    for word in ["allow_tool", "allow_all_tools"] {
        assert_round_trip::<hv_contracts::ports::work::ApprovalDecisionWord>(word, json!(word));
    }
}

#[test]
fn aw_a_request_carries_its_offered_set_and_its_options_follow_it() {
    let offered = json!([
        "allow_once",
        "allow_tool",
        "allow_all_tools",
        "deny",
        "edit"
    ]);
    let value = with(approval_request(), "offered", offered);
    assert_round_trip::<ServerRequest>("a request with its offered set", value.clone());
    let request: ServerRequest = serde_json::from_value(value).expect("decode");
    let ids: Vec<String> = request
        .options()
        .iter()
        .map(|o| o.id.as_str().to_owned())
        .collect();
    assert_eq!(
        ids,
        [
            "allow_once",
            "allow_tool",
            "allow_all_tools",
            "deny",
            "edit"
        ],
        "the options are the offered set, in its order"
    );
}

#[test]
fn aw_an_offered_set_out_of_its_bounds_is_refused() {
    assert_round_trip::<ServerRequest>(
        "a bare approval offering allow_once and deny",
        with(
            bare_approval_request(),
            "offered",
            json!(["allow_once", "deny"]),
        ),
    );
    assert_refused::<ServerRequest>(
        "no allow_once",
        with(
            bare_approval_request(),
            "offered",
            json!(["allow_tool", "deny"]),
        ),
    );
    assert_refused::<ServerRequest>(
        "no deny",
        with(
            bare_approval_request(),
            "offered",
            json!(["allow_once", "allow_tool"]),
        ),
    );
    assert_refused::<ServerRequest>(
        "a duplicate",
        with(
            approval_request(),
            "offered",
            json!(["allow_once", "deny", "deny"]),
        ),
    );
    assert_refused::<ServerRequest>(
        "a present null",
        with(approval_request(), "offered", Value::Null),
    );
    assert_refused::<ServerRequest>(
        "an offered set on a result request",
        with(result_request(), "offered", json!(["allow_once", "deny"])),
    );
}

#[test]
fn aw_the_all_tools_ceiling_decodes_and_names_what_it_leaves_out() {
    let ceiling = json!({"except": ["starts_process", "starts_run", "outlives_session", "reaches_network", "opaque"], "expires_at_unix_ms": 1762610460000_u64});
    assert_round_trip::<ApprovalBody>(
        "the all-tools ceiling",
        with(approval_value(), "all_tools", ceiling),
    );
    let narrow = json!({"except": ["starts_run", "outlives_session", "reaches_network", "opaque"], "expires_at_unix_ms": 1762610460000_u64});
    assert_refused::<ApprovalBody>(
        "a ceiling that does not leave out starts_process",
        with(approval_value(), "all_tools", narrow),
    );
    let fetching = json!({"except": ["starts_process", "starts_run", "outlives_session", "opaque"], "expires_at_unix_ms": 1762610460000_u64});
    assert_refused::<ApprovalBody>(
        "a ceiling that does not leave out reaches_network",
        with(approval_value(), "all_tools", fetching),
    );
    assert_refused::<ApprovalBody>(
        "a present null ceiling",
        with(approval_value(), "all_tools", Value::Null),
    );
}

#[test]
fn aw_a_tool_carries_its_target_admission_and_refusal() {
    let tool = with(
        with(
            with(
                tool_value(),
                "target",
                json!({"path": "src/main.rs", "host": null}),
            ),
            "admitted_by",
            json!({"kind": "grant", "body": {"scope": "tool"}}),
        ),
        "refusal",
        json!({"kind": "protected_read", "pattern": "$HYPER_HOME/keys"}),
    );
    assert_round_trip::<ToolBody>("target, admitted_by and refusal", tool);
    assert_round_trip::<ToolBody>(
        "asked",
        with(
            tool_value(),
            "admitted_by",
            json!({"kind": "asked", "body": {}}),
        ),
    );
    assert_round_trip::<ToolBody>(
        "a rule",
        with(
            tool_value(),
            "admitted_by",
            json!({"kind": "rule", "body": {"rule": "workspace-reads"}}),
        ),
    );
    assert_round_trip::<ToolBody>(
        "a network host",
        with(
            tool_value(),
            "target",
            json!({"path": null, "host": "example.org"}),
        ),
    );
    assert_refused::<ToolBody>(
        "a target naming neither",
        with(tool_value(), "target", json!({"path": null, "host": null})),
    );
    assert_refused::<ToolBody>(
        "an unknown grant scope",
        with(
            tool_value(),
            "admitted_by",
            json!({"kind": "grant", "body": {"scope": "everything"}}),
        ),
    );
    assert_refused::<ToolBody>(
        "an unknown refusal kind",
        with(
            tool_value(),
            "refusal",
            json!({"kind": "other", "pattern": "x"}),
        ),
    );
}

#[test]
fn aw_the_four_new_operations_decode() {
    for word in ["edit", "command", "fetch", "agent"] {
        assert_round_trip::<ToolBody>(word, with(tool_value(), "operation", json!(word)));
    }
}

#[test]
fn aw_an_item_carries_its_stretch_summary() {
    let item = item_value();
    let summary = json!({"text": "read the settings and ran the tests", "first_item": item["id"].clone(), "summary_call": serde_json::to_value(common::op(1)).expect("encode the operation id")});
    assert_round_trip::<Item>(
        "a stretch summary on the item",
        with(item.clone(), "stretch_summary", summary),
    );
    assert_refused::<Item>(
        "a present null stretch summary",
        with(item, "stretch_summary", Value::Null),
    );
}

#[test]
fn aw_an_assistant_message_names_its_part() {
    for part in ["commentary", "answer"] {
        assert_round_trip::<MessageBody>(
            part,
            with(message_value(MessageRole::Assistant), "part", json!(part)),
        );
    }
    assert_refused::<MessageBody>(
        "a part on a person's message",
        with(message_value(MessageRole::You), "part", json!("answer")),
    );
}

#[test]
fn aw_an_explainer_item_decodes_and_refuses_active_markup() {
    let explainer = |markup: &str| {
        with(
            item_value(),
            "body",
            json!({"kind": "explainer", "body": {"title": "How the cache works", "markup": markup, "text_fallback": "The cache keeps the last read.", "height_max": 400}}),
        )
    };
    assert_round_trip::<Item>(
        "an explainer",
        explainer(
            "<p>The <b>cache</b> keeps <img src=\"data:image/png;base64,AAAA\"> the last read.</p>",
        ),
    );
    assert_refused::<Item>(
        "a script element",
        explainer("<p>x</p><script>alert(1)</script>"),
    );
    assert_refused::<Item>("an event attribute", explainer("<p onclick=\"go()\">x</p>"));
    assert_refused::<Item>(
        "a network address",
        explainer("<img src=\"https://example.org/x.png\">"),
    );
}

#[test]
fn aw_the_policy_port_names_the_grant_scope_and_the_call_reach() {
    use hv_contracts::ports::policy::{SessionGrant, ToolRequest};
    let grant = json!({"tool": "read", "specifier": null, "granted_at_unix_ms": 1, "expires_at_unix_ms": 2, "request": "req-1", "answered_via": null, "scope": "tool"});
    assert_round_trip::<SessionGrant>("a tool-wide grant", grant);
    let exact = json!({"tool": "read", "specifier": null, "granted_at_unix_ms": 1, "expires_at_unix_ms": 2, "request": "req-1", "answered_via": null, "scope": "request"});
    assert_refused::<SessionGrant>("an exact-request grant with no specifier", exact);
    let request = json!({"tool": "read", "specifier": "src/a.rs", "cwd": null, "risk_flags": [], "now_unix_ms": 1, "reach": "contained"});
    let back = round_trip::<ToolRequest>(&request).expect("a request with its reach");
    assert_eq!(back["reach"], json!("contained"), "the reach is kept");
    let fetch = json!({"tool": "web_fetch", "specifier": "https://example.org/", "cwd": null, "risk_flags": [], "now_unix_ms": 1, "reach": "reaches_network"});
    let back = round_trip::<ToolRequest>(&fetch).expect("a network request with its reach");
    assert_eq!(
        back["reach"],
        json!("reaches_network"),
        "the network reach is kept"
    );
    let future = json!({"tool": "read", "specifier": "src/a.rs", "cwd": null, "risk_flags": [], "now_unix_ms": 1, "reach": "a_later_word"});
    let back = round_trip::<ToolRequest>(&future)
        .expect("an unknown reach word never refuses the request");
    assert!(
        back.get("reach").is_none_or(Value::is_null),
        "an unknown reach word reads as opaque (absent)"
    );
}
