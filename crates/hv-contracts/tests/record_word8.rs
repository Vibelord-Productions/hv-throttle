//! The conversation record's word 8 reader for the journalled `model_declined`
//! execution result. The writer lands after this reader, so this test pins the
//! closed value and its schema before any journal producer uses it.
#![cfg(feature = "conv-rocket-app")]

use hv_contracts::conversation::rocket_app::{ExitReason, schema::WireSchema};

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
