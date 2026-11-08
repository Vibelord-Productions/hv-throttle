//! The Result card (J8; agreed with Lanes and the Hypervibe coordinator on
//! 8 November): the `work/result` server request, its `result` item and
//! its `accept` or `reject` answer round-trip; its bounds hold; and the
//! decoder and the builders refuse a `not_checked` verdict without a
//! reason, an option set without `accept` or with `cancel`, a fallback that
//! accepts, an unknown option id and a diff that is not a `diff_ref`.
#![cfg(feature = "conv-rocket-app")]

mod common;

use hv_contracts::conversation::rocket_app::codec::{DecodeError, decode, encode};
use hv_contracts::conversation::rocket_app::*;
use serde_json::{Value, json};

use common::BODY_MAX;

/// The `work/result` request of the fixtures (request 6).
fn result_request() -> ServerRequest {
    common::server_requests().remove(5)
}

/// The pointer and message of the refusal of `bytes`, which must be a
/// `DecodeError::Invalid`.
fn invalid_at(bytes: &[u8]) -> (String, String) {
    match decode(bytes, BODY_MAX) {
        Err(DecodeError::Invalid { pointer, message }) => (pointer, message),
        other => panic!("expected an invalid value, got {other:?}"),
    }
}

fn option(id: &str, role: OptionRole) -> DecisionOption {
    DecisionOption {
        id: common::name(id),
        role: Some(role),
    }
}

#[test]
fn a_result_request_and_its_answer_round_trip_through_the_codec() {
    let request = result_request();
    assert_eq!(request.payload.kind(), "work/result");
    assert_eq!(request.payload.decision_kind(), DecisionKind::Result);
    assert_eq!(DecisionKind::Result.wire(), "result");
    let params = Params::for_server_request(request.clone());
    assert_eq!(params.method(), MethodName::WorkResult);
    assert!(MethodName::WorkResult.is_server_request());
    assert_eq!(MethodName::WorkResult.capability(), None);
    let message = Message::Request(Request::new(1, params));
    let bytes = encode(&message, BODY_MAX).expect("encode");
    assert_eq!(decode(&bytes, BODY_MAX).expect("decode"), message);

    let answer = common::answer(6, AnswerBody::Result(ResultDecision::Reject));
    let reply = Message::Response(Response::new(1, ResultBody::WorkResult(answer.clone())));
    let bytes = encode(&reply, BODY_MAX).expect("encode");
    assert_eq!(decode(&bytes, BODY_MAX).expect("decode"), reply);
    let body = serde_json::to_value(&answer.body).expect("body");
    assert_eq!(body, json!({ "kind": "result", "body": "reject" }));
    assert!(DecisionIdentity::of_request(&request).matches(&answer));
}

#[test]
fn a_result_offers_accept_then_reject_by_option_id_and_never_cancel() {
    let request = result_request();
    assert_eq!(
        request.options(),
        [
            option("accept", OptionRole::Approve),
            option("reject", OptionRole::Reject),
        ]
    );
    for decision in ResultDecision::ALL {
        assert_eq!(decision.option_id().as_str(), decision.wire());
    }
    assert_eq!(ResultDecision::Accept.role(), OptionRole::Approve);
    assert_eq!(ResultDecision::Reject.role(), OptionRole::Reject);
    assert_eq!(
        ApprovalDecision::AllowAlways.option_id().as_str(),
        "allow_always"
    );
    // Cancel is a local dismiss: never a decision and never an option.
    assert!(ResultDecision::from_wire("cancel").is_none());
    assert!(
        request
            .options()
            .iter()
            .all(|option| option.id.as_str() != "cancel")
    );
}

#[test]
fn an_option_set_without_accept_or_with_cancel_is_refused() {
    let accept = option("accept", OptionRole::Approve);
    let reject = option("reject", OptionRole::Reject);
    assert_eq!(
        ResultRequest::check_options(&[accept.clone(), reject.clone()]),
        Ok(())
    );
    let cancel = option("cancel", OptionRole::Reject);
    for (options, refusal) in [
        (vec![reject.clone()], DecisionError::ResultOptions),
        (
            vec![reject.clone(), accept.clone()],
            DecisionError::ResultOptions,
        ),
        (
            vec![accept.clone(), option("reject", OptionRole::Custom)],
            DecisionError::ResultOptions,
        ),
        (
            vec![
                accept.clone(),
                reject.clone(),
                option("edit", OptionRole::Custom),
            ],
            DecisionError::ResultOptions,
        ),
        (
            vec![accept.clone(), reject.clone(), cancel.clone()],
            DecisionError::CancelOption,
        ),
        (vec![accept.clone(), cancel], DecisionError::CancelOption),
        (Vec::new(), DecisionError::ResultOptions),
    ] {
        assert_eq!(
            ResultRequest::check_options(&options),
            Err(refusal),
            "{options:?}"
        );
    }
}

#[test]
fn a_not_checked_verdict_without_a_reason_is_refused() {
    assert_eq!(
        VerdictSummary::new(VerdictState::NotChecked, None, None),
        Err(ResultError::NotCheckedWithoutReason)
    );
    let blocked = VerdictSummary::new(
        VerdictState::NotChecked,
        Some(common::short("no worker")),
        None,
    )
    .expect("a reason is enough");
    assert_eq!(
        blocked.reason.as_ref().map(|r| r.as_str()),
        Some("no worker")
    );
    // The other states need no reason.
    for state in [
        VerdictState::Pass,
        VerdictState::Fail,
        VerdictState::Inconclusive,
        VerdictState::Error,
    ] {
        assert!(VerdictSummary::new(state, None, None).is_ok(), "{state}");
    }

    // The decoder refuses it at the verdict.
    let json = common::fixture_json("request work/result");
    let (pointer, message) = invalid_at(&common::mutate(
        &json,
        r#""state":"pass""#,
        r#""state":"not_checked""#,
    ));
    assert!(pointer.ends_with("/verdict"), "{pointer}");
    assert!(
        message.starts_with("a `not_checked` verdict needs the reason"),
        "{message}"
    );
    let with_reason = common::mutate(
        &json,
        r#""state":"pass","reason":null"#,
        r#""state":"not_checked","reason":"no worker""#,
    );
    assert!(decode(&with_reason, BODY_MAX).is_ok());

    // A request built directly fails the same check.
    let mut request = result_request();
    let ServerRequestPayload::Result(card) = &mut request.payload else {
        panic!("a result request");
    };
    card.verdict.state = VerdictState::NotChecked;
    assert_eq!(
        request.check(),
        Err(DecisionError::Result(ResultError::NotCheckedWithoutReason))
    );
}

#[test]
fn a_fallback_that_accepts_is_refused_and_one_that_rejects_is_not() {
    let json = common::fixture_json("request work/result");
    let none = r#""expires_at_unix_ms":null,"fallback":null"#;
    let (pointer, message) = invalid_at(&common::mutate(
        &json,
        none,
        r#""expires_at_unix_ms":1762611060000,"fallback":"accept""#,
    ));
    assert_eq!(pointer, "/params/body");
    assert!(
        message.starts_with("the fallback `accept` approves"),
        "{message}"
    );
    let rejects = common::mutate(
        &json,
        none,
        r#""expires_at_unix_ms":1762611060000,"fallback":"reject""#,
    );
    assert!(decode(&rejects, BODY_MAX).is_ok());

    let mut request = result_request();
    request.decision.expires_at_unix_ms = Some(common::T0 + 600_000);
    request.decision.fallback = Some(common::name("accept"));
    assert_eq!(
        request.check(),
        Err(DecisionError::FallbackApproves("accept".to_owned()))
    );
    request.decision.fallback = Some(common::name("reject"));
    assert_eq!(request.check(), Ok(()));
}

#[test]
fn an_unknown_option_id_is_refused() {
    let json = common::fixture_json("request work/result");
    for unknown in ["cancel", "allow_once", "maybe"] {
        let (pointer, message) = invalid_at(&common::mutate(
            &json,
            r#""recommended":null"#,
            &format!(r#""recommended":"{unknown}""#),
        ));
        assert_eq!(pointer, "/params/body", "{unknown}");
        assert!(
            message.starts_with(&format!(
                "decision member `recommended` names no option `{unknown}`"
            )),
            "{message}"
        );
    }
    let recommended = common::mutate(&json, r#""recommended":null"#, r#""recommended":"accept""#);
    assert!(decode(&recommended, BODY_MAX).is_ok());
    for body in [
        r#"{"kind":"result","body":"cancel"}"#,
        r#"{"kind":"result","body":"maybe"}"#,
        r#"{"kind":"result","body":"allow_once"}"#,
        r#"{"kind":"result","body":{"decision":"reject","text":"why"}}"#,
    ] {
        assert!(
            serde_json::from_str::<AnswerBody>(body).is_err(),
            "{body} decoded"
        );
    }
    let accept: AnswerBody =
        serde_json::from_str(r#"{"kind":"result","body":"accept"}"#).expect("accept");
    assert_eq!(accept, AnswerBody::Result(ResultDecision::Accept));
}

#[test]
fn the_diff_is_a_diff_reference() {
    let mut card = common::result_request(common::pass());
    assert_eq!(card.check(), Ok(()));
    card.diff = Some(common::content_ref(
        BodyKind::Markdown,
        PagePart::Content,
        12,
        Some("not a diff"),
    ));
    assert_eq!(card.check(), Err(ResultError::DiffKind(BodyKind::Markdown)));
    card.diff = None;
    assert_eq!(card.check(), Ok(()), "a result may have no diff");

    let json = common::fixture_json("request work/result");
    let (pointer, message) = invalid_at(&common::mutate(
        &json,
        r#""kind":"diff_ref""#,
        r#""kind":"markdown""#,
    ));
    assert!(pointer.ends_with("/payload/body"), "{pointer}");
    assert!(
        message.starts_with("the diff of a result is a `diff_ref` reference, not `markdown`"),
        "{message}"
    );
}

#[test]
fn an_unknown_cost_stays_unknown_and_is_never_zero() {
    let unknown = serde_json::to_value(ResultCost::Unknown {}).expect("cost");
    assert_eq!(unknown, json!({ "kind": "unknown", "body": {} }));
    let line = common::label("$0.42 over 2 attempts");
    let known = serde_json::to_value(ResultCost::Known { line: line.clone() }).expect("cost");
    assert_eq!(
        known,
        json!({ "kind": "known", "body": { "line": "$0.42 over 2 attempts" } })
    );
    assert_ne!(ResultCost::Unknown {}, ResultCost::Known { line });
    // Unknown is a kind of its own: never an empty line, never a number.
    for refused in [
        json!({ "kind": "unknown", "body": { "line": "0" } }),
        json!({ "kind": "known", "body": {} }),
        json!({ "kind": "known", "body": { "line": "" } }),
        json!({ "kind": "known", "body": { "line": 0 } }),
        json!({ "kind": "zero", "body": {} }),
    ] {
        assert!(
            serde_json::from_value::<ResultCost>(refused.clone()).is_err(),
            "{refused}"
        );
    }
}

/// `card` as JSON with `member` replaced by `value`.
fn with_member(card: &ResultRequest, member: &str, value: Value) -> Value {
    let mut json = serde_json::to_value(card).expect("card");
    json[member] = value;
    json
}

#[test]
fn the_evidence_and_the_limitations_are_bounded() {
    let card = common::result_request(common::pass());
    let line = serde_json::to_value(&card.evidence.as_slice()[0]).expect("line");
    let at_bound = with_member(
        &card,
        "evidence",
        Value::Array(vec![line.clone(); LIST_MAX]),
    );
    assert!(serde_json::from_value::<ResultRequest>(at_bound).is_ok());
    let over = with_member(&card, "evidence", Value::Array(vec![line; LIST_MAX + 1]));
    assert!(serde_json::from_value::<ResultRequest>(over).is_err());

    let longest = "l".repeat(LABEL_MAX_BYTES);
    let at_bound = with_member(&card, "limitations", json!([longest]));
    assert!(serde_json::from_value::<ResultRequest>(at_bound).is_ok());
    let too_long = format!("{longest}l");
    let over = with_member(&card, "limitations", json!([too_long]));
    assert!(serde_json::from_value::<ResultRequest>(over).is_err());
    let many = with_member(
        &card,
        "limitations",
        Value::Array(vec![json!("one line"); LIST_MAX + 1]),
    );
    assert!(serde_json::from_value::<ResultRequest>(many).is_err());

    // The candidate's commits are git object ids.
    let mut json = serde_json::to_value(&card).expect("card");
    json["candidate"]["digest"] = json!("not-a-commit");
    assert!(serde_json::from_value::<ResultRequest>(json).is_err());
    let mut json = serde_json::to_value(&card).expect("card");
    json["candidate"]["base"] = json!("b".repeat(64));
    assert!(
        serde_json::from_value::<ResultRequest>(json).is_ok(),
        "a SHA-256 repository's object id"
    );
    // Strict objects: an unknown member is refused.
    let mut json = serde_json::to_value(&card).expect("card");
    json["note"] = json!("free text");
    assert!(serde_json::from_value::<ResultRequest>(json).is_err());
}

#[test]
fn a_result_item_shows_the_decision_identity_of_its_request() {
    let request = result_request();
    let item = common::items_every_kind()
        .into_iter()
        .find(|item| item.body.kind() == ItemKind::Result)
        .expect("a result item");
    let ItemBody::Result(card) = &item.body else {
        panic!("a result body");
    };
    assert_eq!(card.request, request.request);
    assert_eq!(
        DecisionIdentity::of_result_item(&item, card),
        DecisionIdentity::of_request(&request)
    );
    assert_eq!(item.id, request.item);
    let ServerRequestPayload::Result(payload) = &request.payload else {
        panic!("a result request");
    };
    assert_eq!(&card.result, payload);
}
