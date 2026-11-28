//! The Result card (J8; agreed with Lanes and the Hypervibe coordinator on
//! 8 November): the `work/result` server request, its `result` item and
//! its `accept` or `reject` answer round-trip; its bounds hold; and the
//! decoder and the builders refuse a card without a verdict and without the
//! unverified reason, an unverified reason beside a verdict, a reject
//! without its reason category, an option set without `accept` or with
//! `cancel`, a fallback that accepts, an unknown option id and a diff that
//! is not a `diff_ref`. The card names its producer and its receiver as
//! principal references (RK2): both round-trip, an unknown receiver is
//! `null` and never invented, and only the receiver may answer.
#![cfg(feature = "conv-rocket-app")]

mod common;

use hv_contracts::conversation::rocket_app::codec::{DecodeError, decode, encode};
use hv_contracts::conversation::rocket_app::*;
use hv_contracts::eval::{Outcome, RejectCategory, RejectReason};
use hv_contracts::identity::{PrincipalKind, PrincipalRef};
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

    let reject = ResultAnswer::Reject {
        reason: RejectReason {
            category: RejectCategory::NeedsRevision,
            text: Some(common::short("keep the 30-day window too")),
        },
    };
    let answer = common::answer(6, AnswerBody::Result(reject.clone()));
    let reply = Message::Response(Response::new(1, ResultBody::WorkResult(answer.clone())));
    let bytes = encode(&reply, BODY_MAX).expect("encode");
    assert_eq!(decode(&bytes, BODY_MAX).expect("decode"), reply);
    let body = serde_json::to_value(&answer.body).expect("body");
    assert_eq!(
        body,
        json!({
            "kind": "result",
            "body": {
                "kind": "reject",
                "body": {
                    "reason": {
                        "category": "needs_revision",
                        "text": "keep the 30-day window too"
                    }
                }
            }
        })
    );
    assert_eq!(reject.decision(), ResultDecision::Reject);
    assert_eq!(
        reject.reason().map(|reason| reason.category),
        Some(RejectCategory::NeedsRevision)
    );
    let accept = serde_json::to_value(ResultAnswer::Accept {}).expect("accept");
    assert_eq!(accept, json!({ "kind": "accept", "body": {} }));
    assert_eq!(ResultAnswer::Accept {}.decision(), ResultDecision::Accept);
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

// req: EV-03
#[test]
fn a_card_without_a_verdict_needs_its_unverified_reason() {
    let missing = VerdictSummary {
        outcome: None,
        unverified_reason: None,
        verdict_ref: None,
    };
    assert_eq!(missing.check(), Err(ResultError::UnverifiedWithoutReason));
    let blocked = VerdictSummary::unverified(common::short("no worker"));
    assert_eq!(blocked.check(), Ok(()));
    assert_eq!(blocked.outcome, None);
    // An outcome takes no unverified reason; every outcome is a verdict.
    for outcome in Outcome::ALL {
        let verified = VerdictSummary::verified(outcome, None);
        assert_eq!(verified.check(), Ok(()), "{outcome}");
        let both = VerdictSummary {
            unverified_reason: Some(common::short("no worker")),
            ..verified
        };
        assert_eq!(
            both.check(),
            Err(ResultError::ReasonWithOutcome(outcome)),
            "{outcome}"
        );
    }

    // "Not checked" is presentation only: the wire has no such state.
    let json = common::fixture_json("request work/result");
    assert!(json.contains(r#""outcome":"pass","unverified_reason":null"#));
    let not_checked = common::mutate(&json, r#""outcome":"pass""#, r#""outcome":"not_checked""#);
    match decode(&not_checked, BODY_MAX) {
        Err(DecodeError::Enum { pointer, value }) => {
            assert_eq!(pointer, "/params/body/payload/body/verdict/outcome");
            assert_eq!(value, "not_checked");
        }
        other => panic!("expected an unknown outcome, got {other:?}"),
    }
    // The decoder refuses a missing reason and a reason beside a verdict.
    let (pointer, message) = invalid_at(&common::mutate(
        &json,
        r#""outcome":"pass""#,
        r#""outcome":null"#,
    ));
    assert!(pointer.ends_with("/verdict"), "{pointer}");
    assert!(
        message.starts_with("a card without a verdict needs the unverified reason"),
        "{message}"
    );
    let (pointer, message) = invalid_at(&common::mutate(
        &json,
        r#""unverified_reason":null"#,
        r#""unverified_reason":"no worker""#,
    ));
    assert!(pointer.ends_with("/verdict"), "{pointer}");
    assert!(
        message.starts_with("a card with the verdict `pass` has no unverified reason"),
        "{message}"
    );
    let unverified = common::mutate(
        &json,
        r#""outcome":"pass","unverified_reason":null"#,
        r#""outcome":null,"unverified_reason":"no worker""#,
    );
    assert!(decode(&unverified, BODY_MAX).is_ok());

    // A request built directly fails the same check.
    let mut request = result_request();
    let ServerRequestPayload::Result(card) = &mut request.payload else {
        panic!("a result request");
    };
    card.verdict.outcome = None;
    assert_eq!(
        request.check(),
        Err(DecisionError::Result(ResultError::UnverifiedWithoutReason))
    );
}

#[test]
fn a_reject_carries_a_closed_category_and_bounded_text() {
    let spellings: Vec<&str> = RejectCategory::ALL.iter().map(|c| c.as_str()).collect();
    assert_eq!(
        spellings,
        [
            "needs_revision",
            "incorrect",
            "wrong_target",
            "insufficient_evidence",
            "not_needed",
            "other",
        ]
    );
    for category in RejectCategory::ALL {
        let value = serde_json::to_value(category).expect("category");
        assert_eq!(value, json!(category.as_str()));
        assert_eq!(category.word(), category.as_str().replace('_', " "));
    }
    let names: Vec<Value> = RejectCategory::ALL
        .iter()
        .map(|category| json!(category.as_str()))
        .collect();
    assert_eq!(
        <RejectCategory as schema::WireSchema>::schema()["enum"],
        Value::Array(names)
    );
    let outcomes: Vec<Value> = Outcome::ALL
        .iter()
        .map(|outcome| json!(outcome.as_str()))
        .collect();
    assert_eq!(
        <Outcome as schema::WireSchema>::schema()["enum"],
        Value::Array(outcomes)
    );
    let reason = |body: Value| serde_json::from_value::<RejectReason>(body);
    assert!(reason(json!({ "category": "other", "text": null })).is_ok());
    let longest = "t".repeat(TEXT_MAX_BYTES);
    assert!(reason(json!({ "category": "incorrect", "text": longest })).is_ok());
    for refused in [
        json!({ "category": "incorrect" }),
        json!({ "text": null }),
        json!({ "category": "incorrect", "text": "" }),
        json!({ "category": "incorrect", "text": format!("{longest}t") }),
        json!({ "category": "rework", "text": null }),
        json!({ "category": "not checked", "text": null }),
        json!({ "category": "other", "text": null, "note": "more" }),
    ] {
        assert!(reason(refused.clone()).is_err(), "{refused}");
    }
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
        r#"{"kind":"result","body":{"kind":"cancel","body":{}}}"#,
        r#"{"kind":"result","body":{"kind":"maybe","body":{}}}"#,
        r#"{"kind":"result","body":{"kind":"allow_once","body":{}}}"#,
        r#"{"kind":"result","body":"accept"}"#,
        r#"{"kind":"result","body":{"kind":"reject","body":{}}}"#,
        r#"{"kind":"result","body":{"kind":"reject","body":{"reason":{"text":"why"}}}}"#,
        r#"{"kind":"result","body":{"kind":"accept","body":{"reason":null}}}"#,
    ] {
        assert!(
            serde_json::from_str::<AnswerBody>(body).is_err(),
            "{body} decoded"
        );
    }
    let accept: AnswerBody =
        serde_json::from_str(r#"{"kind":"result","body":{"kind":"accept","body":{}}}"#)
            .expect("accept");
    assert_eq!(accept, AnswerBody::Result(ResultAnswer::Accept {}));
    let other: AnswerBody = serde_json::from_str(
        r#"{"kind":"result","body":{"kind":"reject","body":{"reason":{"category":"other","text":null}}}}"#,
    )
    .expect("reject");
    assert_eq!(
        other,
        AnswerBody::Result(common::reject(RejectCategory::Other))
    );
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
fn a_pending_or_unknown_cost_stays_itself_and_is_never_zero() {
    let unknown = serde_json::to_value(ResultCost::Unknown { reason: None }).expect("cost");
    assert_eq!(unknown, json!({ "kind": "unknown", "body": {} }));
    let line = common::label("$0.42 over 2 attempts");
    let known = serde_json::to_value(ResultCost::Known { line: line.clone() }).expect("cost");
    assert_eq!(
        known,
        json!({ "kind": "known", "body": { "line": "$0.42 over 2 attempts" } })
    );
    assert_ne!(
        ResultCost::Unknown { reason: None },
        ResultCost::Known { line }
    );
    // Pending (usage not settled yet) round-trips as a kind of its own,
    // through the codec too, and is neither zero nor unknown.
    let pending = serde_json::to_value(ResultCost::Pending {}).expect("cost");
    assert_eq!(pending, json!({ "kind": "pending", "body": {} }));
    assert_eq!(
        serde_json::from_value::<ResultCost>(pending).expect("pending"),
        ResultCost::Pending {}
    );
    assert_ne!(ResultCost::Pending {}, ResultCost::Unknown { reason: None });
    let mut request = result_request();
    if let ServerRequestPayload::Result(card) = &mut request.payload {
        card.cost = ResultCost::Pending {};
    }
    let message = Message::Request(Request::new(1, Params::for_server_request(request)));
    let bytes = encode(&message, BODY_MAX).expect("encode");
    assert!(
        String::from_utf8(bytes.clone())
            .expect("UTF-8")
            .contains(r#""cost":{"kind":"pending","body":{}}"#)
    );
    assert_eq!(decode(&bytes, BODY_MAX).expect("decode"), message);
    // Unknown and pending are kinds of their own: never an empty line, never
    // a number.
    for refused in [
        json!({ "kind": "unknown", "body": { "line": "0" } }),
        json!({ "kind": "pending", "body": { "line": "$0.00" } }),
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

#[test]
fn the_card_names_its_producer_and_its_receiver_and_round_trips() {
    // Both principals travel with the request, through the codec and as
    // the card's item, with the identity module's spelling.
    let request = result_request();
    let message = Message::Request(Request::new(1, Params::for_server_request(request.clone())));
    let bytes = encode(&message, BODY_MAX).expect("encode");
    assert_eq!(decode(&bytes, BODY_MAX).expect("decode"), message);
    let card = common::result_request(common::pass());
    let json = serde_json::to_value(&card).expect("card");
    assert_eq!(
        json["producer"],
        json!({"kind": "lane_agent", "id": "@desk.rocket", "org": "org-hyper"})
    );
    assert_eq!(
        json["receiver"],
        json!({"kind": "person", "id": "usr-host", "org": "org-hyper"})
    );
    let back: ResultRequest = serde_json::from_value(json).expect("decode");
    assert_eq!(back, card);
    assert_eq!(back.producer, common::producer());
    assert_eq!(back.receiver, Some(common::receiver()));

    // An unknown receiver is `null`, present like every other member: the
    // card never invents one, and it round-trips as unknown.
    let unknown = ResultRequest {
        receiver: None,
        ..card.clone()
    };
    let json = serde_json::to_value(&unknown).expect("card");
    assert_eq!(json["receiver"], Value::Null);
    let back: ResultRequest = serde_json::from_value(json).expect("decode");
    assert_eq!(back.receiver, None);
    assert_eq!(back, unknown);

    // Every member is required: a card without its producer, or with the
    // receiver member left out, is refused; so is a producer of `null`.
    for member in ["producer", "receiver"] {
        let mut json = serde_json::to_value(&card).expect("card");
        json.as_object_mut().expect("object").remove(member);
        assert!(
            serde_json::from_value::<ResultRequest>(json).is_err(),
            "{member} left out"
        );
    }
    let no_producer = with_member(&card, "producer", Value::Null);
    assert!(serde_json::from_value::<ResultRequest>(no_producer).is_err());
    // A principal is strict: an unknown member, an unknown kind, an empty
    // id or a missing organization is refused.
    let principal = |value: Value| with_member(&card, "receiver", value);
    for refused in [
        json!({"kind": "person", "id": "usr-host", "org": "org-hyper", "role": "lead"}),
        json!({"kind": "team", "id": "usr-host", "org": "org-hyper"}),
        json!({"kind": "person", "id": "", "org": "org-hyper"}),
        json!({"kind": "person", "id": "usr-host"}),
    ] {
        assert!(
            serde_json::from_value::<ResultRequest>(principal(refused.clone())).is_err(),
            "{refused}"
        );
    }
    let device = principal(json!({"kind": "device", "id": "dev-phone", "org": "org-hyper"}));
    let back: ResultRequest = serde_json::from_value(device).expect("a device receiver");
    assert_eq!(
        back.receiver,
        Some(PrincipalRef::new(PrincipalKind::Device, "dev-phone", "org-hyper").unwrap())
    );

    // The card's item carries the same principals as its request.
    let item = common::items_every_kind()
        .into_iter()
        .find(|item| item.body.kind() == ItemKind::Result)
        .expect("a result item");
    let ItemBody::Result(shown) = &item.body else {
        panic!("a result body");
    };
    assert_eq!(shown.result.producer, common::producer());
    assert_eq!(shown.result.receiver, Some(common::receiver()));
}

#[test]
fn only_the_receiver_may_answer_the_card() {
    let card = common::result_request(common::pass());
    let receiver = common::receiver();
    assert!(card.answerable_by(receiver.id.as_str()));
    // Not the producer, not another person, not a near miss.
    assert!(!card.answerable_by(common::producer().id.as_str()));
    assert!(!card.answerable_by("usr-guest"));
    assert!(!card.answerable_by("usr-hos"));
    assert!(!card.answerable_by("usr-host "));
    assert!(!card.answerable_by(""));
    // With the receiver unknown nobody may answer, the receiver's id
    // included: an answer never reaches Work on a guess.
    let unknown = ResultRequest {
        receiver: None,
        ..card
    };
    assert!(!unknown.answerable_by(receiver.id.as_str()));
    assert!(!unknown.answerable_by(""));
}
