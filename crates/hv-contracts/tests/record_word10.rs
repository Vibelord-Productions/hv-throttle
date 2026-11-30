//! The conversation record's word 10 reader for `AdmittedBy` `lfg`, the
//! session's standing /lfg (allow without asking) under the same floors
//! (VIBE-3724; CAD-3873 FINAL). The reader lands before rocket-update's
//! writer: this test pins the closed value, its empty body and its schema,
//! as word 9's test pins `throttle_call_failed`.
#![cfg(feature = "conv-rocket-app")]

use hv_contracts::conversation::rocket_app::{AdmittedBy, schema::WireSchema, word10};
use serde_json::json;

#[test]
fn w10_lfg_is_an_admission_with_an_empty_body() {
    let wire = json!({"kind": "lfg", "body": {}});
    let read = serde_json::from_value::<AdmittedBy>(wire.clone());
    assert!(
        read.is_ok(),
        "OBSERVED {read:?}; EXPECTED the word-10 reader to decode AdmittedBy lfg"
    );
    let written = serde_json::to_value(read.expect("decoded")).expect("encoded");
    assert_eq!(
        written, wire,
        "AdmittedBy lfg must encode back byte for byte"
    );
}

#[test]
fn w10_lfg_takes_no_member_in_its_body() {
    let read =
        serde_json::from_value::<AdmittedBy>(json!({"kind": "lfg", "body": {"scope": "tool"}}));
    assert!(
        read.is_err(),
        "OBSERVED {read:?}; EXPECTED a member in lfg's body to be refused (a later member is a later word)"
    );
}

#[test]
fn w10_lfg_is_in_the_exported_schema() {
    let schema = AdmittedBy::schema().to_string();
    assert!(
        schema.contains("\"lfg\""),
        "OBSERVED schema {schema}; EXPECTED the lfg kind in AdmittedBy's exported schema"
    );
}

#[test]
fn w10_table_has_only_the_lfg_admission() {
    assert!(word10::WORD10_MEMBERS.is_empty());
    assert!(word10::WORD10_KINDS.is_empty());
    assert_eq!(word10::WORD10_VALUES.len(), 1);
    assert_eq!(word10::WORD10_VALUES[0].type_name, "AdmittedBy");
    assert_eq!(word10::WORD10_VALUES[0].value, "lfg");
    assert_eq!(word10::WORD10_VALUES[0].word, word10::WORD);
}
