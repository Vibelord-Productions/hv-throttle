//! The conversation record's word 9 reader for the execution reason
//! `throttle_call_failed` (VIBE-3832): this test pins the closed value and its
//! schema, as word 8's test pins `model_declined`.
#![cfg(feature = "conv-rocket-app")]

use hv_contracts::conversation::rocket_app::{ExitReason, schema::WireSchema, word9};
use hv_contracts::model::WireEnum;

#[test]
fn w9_throttle_call_failed_is_a_registered_exit_reason() {
    assert_eq!(
        ExitReason::from_wire("throttle_call_failed").map(|reason| reason.wire()),
        Some("throttle_call_failed"),
        "the word-9 reader must decode the execution reason"
    );
    assert!(
        ExitReason::schema()["enum"]
            .as_array()
            .is_some_and(|values| values.iter().any(|value| value == "throttle_call_failed")),
        "the word-9 value must be present in the exported closed enum"
    );
}

#[test]
fn w9_table_has_only_the_throttle_call_failed_value() {
    assert!(word9::WORD9_MEMBERS.is_empty());
    assert!(word9::WORD9_KINDS.is_empty());
    assert_eq!(word9::WORD9_VALUES.len(), 1);
    assert_eq!(word9::WORD9_VALUES[0].type_name, "ExitReason");
    assert_eq!(word9::WORD9_VALUES[0].value, "throttle_call_failed");
    assert_eq!(word9::WORD9_VALUES[0].word, word9::WORD);
}
