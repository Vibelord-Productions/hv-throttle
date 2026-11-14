//! C-23's `edit ‹words›` approval answer (coordinator ruling, 14 November
//! 2026; J13 provisional row r7 with the commission card): one answer that
//! denies the pending effect and steers the agent with the person's words.
//! On the wire it is the answer body `edit`, adjacently tagged like the
//! other decisions: `{"kind":"edit","body":{"instruction":"…"}}`. The
//! approval option the person picks stays `ApprovalDecision::Edit` (`edit`,
//! role custom), so every existing answer keeps its bytes. Tests first.

#![cfg(feature = "conv-rocket-app")]

use hv_contracts::conversation::rocket_app::{AnswerBody, ApprovalDecision};

const EDIT: &str =
    r#"{"kind":"edit","body":{"instruction":"use the fast suite, not the full one"}}"#;

#[test]
fn an_edit_answer_carries_the_instruction_byte_for_byte() {
    let body: AnswerBody = serde_json::from_str(EDIT).expect("an edit answer");
    let AnswerBody::Edit { instruction } = &body else {
        panic!("OBSERVED {body:?}; EXPECTED the edit answer");
    };
    assert_eq!(instruction.as_str(), "use the fast suite, not the full one");
    assert_eq!(serde_json::to_string(&body).unwrap(), EDIT);
}

#[test]
fn the_edit_option_alone_is_still_an_approval_decision() {
    let body: AnswerBody =
        serde_json::from_str(r#"{"kind":"approval","body":"edit"}"#).expect("the option word");
    assert_eq!(body, AnswerBody::Approval(ApprovalDecision::Edit));
}

#[test]
fn an_edit_answer_without_words_is_refused_at_decode() {
    assert!(serde_json::from_str::<AnswerBody>(r#"{"kind":"edit","body":{}}"#).is_err());
    assert!(
        serde_json::from_str::<AnswerBody>(r#"{"kind":"edit","body":{"instruction":""}}"#).is_err(),
        "an empty instruction is not an edit"
    );
}
