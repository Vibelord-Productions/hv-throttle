//! The commission card (S15, HV-02): the `/hypercode` draft as a `commission`
//! item, the `work/commission` server request it opens, and the answer that
//! commits it or revises it as a new commission. Written before the types
//! (tests first, the standing method): every case is red by name at the base,
//! where `rocket.app/1` has no commission item and no commission request.
//!
//! The wire forms are fixed here, byte for byte, as the J13 provisional row
//! r7 in `docs/architecture/decisions.md` spells them; the schema export,
//! the goldens and the conformance kit that carry them are integrate's
//! re-bless at composition.

#![cfg(feature = "conv-rocket-app")]

use hv_contracts::conversation::rocket_app::{
    AnswerBody, CommissionAnswer, CommissionCard, CommissionDecision, CommissionState,
    CommissionTerms, ItemBody, ItemKind, ServerRequestPayload, WireEnum,
};

/// A draft card's terms, as the engine composes them from `/hypercode`.
const TERMS: &str = r#"{"objective":"Fix the anchor parser so select:: keeps nested anchors, with a regression test.","source":{"repository":null,"base":"3f574290aa1b2c3d4e5f60718293a4b5c6d7e8f9"},"recipe":{"profile":"rust-node","argv":["scripts/check.sh","--fast"]},"budget":{"inference_micro_usd":4000000},"deadline":{"minutes":2880},"receiver":{"kind":"person","id":"usr-host","realm":"local"}}"#;

fn card_json(state: &str) -> String {
    format!(
        r#"{{"request":"req-6","operation_id":"0193f1c2-7a4e-7d10-9b2c-3f5e6a7b8c9d","revision":1,"generation":1,"commission":{TERMS},"state":{state}}}"#
    )
}

#[test]
fn a_draft_commission_card_decodes_and_re_encodes_byte_for_byte() {
    let json = card_json(r#"{"kind":"draft"}"#);
    let card: CommissionCard = serde_json::from_str(&json).expect("a draft commission card");
    assert_eq!(card.state, CommissionState::Draft);
    assert_eq!(
        card.commission.objective.as_str(),
        "Fix the anchor parser so select:: keeps nested anchors, with a regression test."
    );
    assert_eq!(card.commission.recipe.profile.as_str(), "rust-node");
    assert_eq!(card.commission.budget.inference_micro_usd().0, 4_000_000);
    assert_eq!(card.commission.deadline.minutes.get(), 2880);
    let encoded = serde_json::to_string(&card).expect("encode");
    assert_eq!(
        encoded, json,
        "OBSERVED the re-encoded draft card differs; EXPECTED byte parity with the fixture"
    );
}

#[test]
fn a_commissioned_card_names_its_commission_and_a_superseded_one_its_successor() {
    let commissioned = card_json(r#"{"kind":"commissioned","body":{"commission":"c-7f3a2"}}"#);
    let card: CommissionCard = serde_json::from_str(&commissioned).expect("a commissioned card");
    assert!(matches!(
        &card.state,
        CommissionState::Commissioned { commission } if commission.as_str() == "c-7f3a2"
    ));
    assert_eq!(serde_json::to_string(&card).unwrap(), commissioned);
    let superseded =
        card_json(r#"{"kind":"superseded","body":{"commission":"c-7f3a2","by":"c-8b1d4"}}"#);
    let card: CommissionCard = serde_json::from_str(&superseded).expect("a superseded card");
    assert!(matches!(
        &card.state,
        CommissionState::Superseded { commission, by }
            if commission.as_str() == "c-7f3a2" && by.as_str() == "c-8b1d4"
    ));
    assert_eq!(serde_json::to_string(&card).unwrap(), superseded);
}

#[test]
fn the_commission_item_kind_and_request_payload_are_spelled_commission() {
    assert_eq!(ItemKind::Commission.wire(), "commission");
    let item = format!(
        r#"{{"kind":"commission","body":{}}}"#,
        card_json(r#"{"kind":"draft"}"#)
    );
    let body: ItemBody = serde_json::from_str(&item).expect("a commission item body");
    assert!(matches!(body, ItemBody::Commission(_)));
    assert_eq!(serde_json::to_string(&body).unwrap(), item);
    let payload = format!(r#"{{"kind":"work/commission","body":{TERMS}}}"#);
    let request: ServerRequestPayload =
        serde_json::from_str(&payload).expect("a work/commission payload");
    assert!(matches!(request, ServerRequestPayload::Commission(_)));
    assert_eq!(serde_json::to_string(&request).unwrap(), payload);
    let options: Vec<String> = CommissionDecision::options()
        .into_iter()
        .map(|option| option.id.to_string())
        .collect();
    assert_eq!(
        options,
        ["commit", "revise"],
        "the card's two options, in order"
    );
}

#[test]
fn the_answer_commits_or_revises_and_nothing_else() {
    for (json, decision) in [
        (
            r#"{"kind":"commission","body":{"kind":"commit","body":{}}}"#,
            CommissionDecision::Commit,
        ),
        (
            r#"{"kind":"commission","body":{"kind":"revise","body":{}}}"#,
            CommissionDecision::Revise,
        ),
    ] {
        let body: AnswerBody = serde_json::from_str(json).expect("a commission answer");
        let AnswerBody::Commission(answer) = &body else {
            panic!("OBSERVED {body:?}; EXPECTED a commission answer");
        };
        assert_eq!(answer.decision(), decision);
        assert_eq!(serde_json::to_string(&body).unwrap(), json);
    }
    assert!(
        serde_json::from_str::<CommissionAnswer>(r#"{"kind":"accept","body":{}}"#).is_err(),
        "a result word is not a commission answer"
    );
    let _: CommissionTerms = serde_json::from_str(TERMS).unwrap();
}

#[test]
fn a_zero_budget_or_deadline_is_refused_at_decode() {
    let zero_budget = TERMS.replace(
        r#""inference_micro_usd":4000000"#,
        r#""inference_micro_usd":0"#,
    );
    assert!(serde_json::from_str::<CommissionTerms>(&zero_budget).is_err());
    let zero_deadline = TERMS.replace(r#""minutes":2880"#, r#""minutes":0"#);
    assert!(serde_json::from_str::<CommissionTerms>(&zero_deadline).is_err());
}
