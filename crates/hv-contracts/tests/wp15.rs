//! WP-15 wire behaviour and malformed-payload sabotage legs.
#![cfg(feature = "conv-rocket-app")]
mod common;
use hv_contracts::conversation::rocket_app::codec::{decode, encode};
use hv_contracts::conversation::rocket_app::*;
use hv_contracts::ports::inference::ReplaySubstitute;
use serde_json::json;

#[test]
fn thread_list_attention_is_required_closed_and_independent_of_request_count() {
    let summary = common::added_results()
        .into_iter()
        .find_map(|result| match result {
            ResultBody::ThreadList(page) => page.threads.into_iter().next(),
            _ => None,
        })
        .expect("thread/list fixture");
    for (attention, word) in [
        (ThreadAttention::NeedsApproval, "needs_approval"),
        (ThreadAttention::NeedsInput, "needs_input"),
        (ThreadAttention::None, "none"),
    ] {
        let row = ThreadSummary {
            attention,
            ..summary.clone()
        };
        let value = serde_json::to_value(&row).unwrap();
        assert_eq!(value["attention"], word);
        assert_eq!(
            serde_json::from_value::<ThreadSummary>(value.clone()).unwrap(),
            row
        );
        let response = Message::Response(Response::new(
            1,
            ResultBody::ThreadList(ThreadListResult {
                threads: BoundedVec::new(vec![row]).unwrap(),
                next: None,
            }),
        ));
        let bytes = encode(&response, common::BODY_MAX).unwrap();
        assert_eq!(decode(&bytes, common::BODY_MAX).unwrap(), response);
    }
    let value = serde_json::to_value(&summary).unwrap();
    let mut absent = value.clone();
    absent.as_object_mut().unwrap().remove("attention");
    assert!(serde_json::from_value::<ThreadSummary>(absent).is_err());
    for invalid in [json!(null), json!("working"), json!({"needs_input": {}})] {
        let mut planted = value.clone();
        planted["attention"] = invalid;
        assert!(serde_json::from_value::<ThreadSummary>(planted).is_err());
    }
    let mut extra = value;
    extra["guessed_attention"] = json!("needs_input");
    assert!(serde_json::from_value::<ThreadSummary>(extra).is_err());
}

#[test]
fn retired_input_methods_are_unknown_on_every_frame_surface() {
    for word in ["input/acquire", "input/release", "input/transfer"] {
        assert!(MethodName::from_wire(word).is_none());
        let forged = json!({"jsonrpc":"2.0", "id":1, "method":word,
            "params":{"method":word,"body":{}}});
        assert!(decode(&serde_json::to_vec(&forged).unwrap(), common::BODY_MAX).is_err());
        let forged = json!({"jsonrpc":"2.0", "id":1, "result":{"method":word,"body":{}}});
        assert!(decode(&serde_json::to_vec(&forged).unwrap(), common::BODY_MAX).is_err());
    }
}

#[test]
fn checkpoint_coverage_is_required_and_turn_pause_is_nonterminal() {
    let mut turn = common::turn_running();
    turn.state = TurnState::Paused;
    assert_eq!(serde_json::to_value(&turn).unwrap()["state"], "paused");
    assert!(turn.outcome.is_none());
    let message = Message::notification(Notification::new(Event {
        cursor: Some(common::cursor(1)),
        generation: Generation(1),
        thread: common::thread_id(),
        payload: EventPayload::ItemCheckpoint {
            item: common::items_every_kind().remove(0),
            covered_through: Some(2),
        },
    }));
    let bytes = encode(&message, common::BODY_MAX).unwrap();
    assert_eq!(decode(&bytes, common::BODY_MAX).unwrap(), message);
    let mut bad = serde_json::to_value(&message).unwrap();
    bad["params"]["payload"]["body"]
        .as_object_mut()
        .unwrap()
        .remove("covered_through");
    assert!(decode(&serde_json::to_vec(&bad).unwrap(), common::BODY_MAX).is_err());
}

#[test]
fn replay_uses_the_shared_inference_type_without_losing_substitute_evidence() {
    let artefact = Opaque::new("art-original").unwrap();
    let substitute = ReplaySubstitute::Artefact {
        kind: hv_contracts::ports::inference::ArtefactKind::AnthropicThinkingSignature,
        payload: Opaque::new("art-substitute").unwrap(),
    };
    let entry = ReplayEntry {
        item: common::item_id(1),
        disposition: ReplayDisposition::Substituted {
            artefact,
            with: substitute,
        },
    };
    let value = serde_json::to_value(&entry).unwrap();
    assert_eq!(
        value["disposition"]["substituted"]["with"]["artefact"]["payload"],
        "art-substitute"
    );
    assert_eq!(
        serde_json::from_value::<ReplayEntry>(value.clone()).unwrap(),
        entry
    );
    let message = Message::notification(Notification::new(Event {
        cursor: Some(common::cursor(2)),
        generation: Generation(1),
        thread: common::thread_id(),
        payload: EventPayload::ReplayReported {
            report: ReplayReport {
                turn: common::turn_id(),
                request_id: None,
                entries: BoundedVec::new(vec![entry.clone()]).unwrap(),
            },
        },
    }));
    let bytes = encode(&message, common::BODY_MAX).unwrap();
    assert_eq!(decode(&bytes, common::BODY_MAX).unwrap(), message);

    let mut planted = value;
    planted["disposition"]["wrapped"] = json!({"artefact":"forged"});
    assert!(serde_json::from_value::<ReplayEntry>(planted).is_err());
}

#[test]
fn approval_paths_preview_and_answer_origin_survive_roundtrip() {
    let mut request = common::server_requests().remove(1);
    if let ServerRequestPayload::ApprovalFileChange(change) = &mut request.payload {
        change.paths = BoundedVec::new(vec![
            common::label("src/pool/select.rs"),
            common::label("src/pool/test.rs"),
        ])
        .unwrap();
        change.preview = false;
    }
    let value = serde_json::to_value(&request).unwrap();
    assert_eq!(
        serde_json::from_value::<ServerRequest>(value.clone()).unwrap(),
        request
    );
    let mut malformed = value;
    malformed["payload"]["body"]
        .as_object_mut()
        .unwrap()
        .remove("preview");
    assert!(serde_json::from_value::<ServerRequest>(malformed).is_err());
    let mut answer = common::answer(1, AnswerBody::Approval(ApprovalDecision::Deny));
    answer.answered_via = Some(AnswerSurface::Phone);
    let value = serde_json::to_value(&answer).unwrap();
    assert_eq!(value["answered_via"], "phone");
    assert_eq!(
        serde_json::from_value::<Answer>(value.clone()).unwrap(),
        answer
    );
    let mut planted = value;
    planted["answered_via"] = json!("model");
    assert!(serde_json::from_value::<Answer>(planted).is_err());
}
