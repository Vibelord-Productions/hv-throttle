//! The conversation record's word 8 reader for the journalled `model_declined`
//! execution result. The writer lands after this reader, so this test pins the
//! closed value and its schema before any journal producer uses it.
#![cfg(feature = "conv-rocket-app")]

use hv_contracts::conversation::rocket_app::{ExitReason, schema::WireSchema, word8};
use hv_contracts::model::WireEnum;

#[test]
fn w8_model_declined_is_a_registered_exit_reason() {
    assert_eq!(
        ExitReason::from_wire("model_declined").map(|reason| reason.wire()),
        Some("model_declined"),
        "the word-8 reader must decode the journalled execution reason"
    );
    assert!(
        ExitReason::schema()["enum"]
            .as_array()
            .is_some_and(|values| values.iter().any(|value| value == "model_declined")),
        "the word-8 value must be present in the exported closed enum"
    );
}

#[test]
fn w8_table_has_only_the_model_declined_value() {
    assert!(word8::WORD8_MEMBERS.is_empty());
    assert!(word8::WORD8_KINDS.is_empty());
    assert_eq!(word8::WORD8_VALUES.len(), 1);
    assert_eq!(word8::WORD8_VALUES[0].type_name, "ExitReason");
    assert_eq!(word8::WORD8_VALUES[0].value, "model_declined");
    assert_eq!(word8::WORD8_VALUES[0].word, word8::WORD);
}
