//! The conversation record's word 5: the one member of the VIBE-3682 unit
//! "a declined model call says so" (the coordinator's ruling of 23 November
//! 2026: word 5 is this one member; the readers member once called word 5 is
//! word 6). The error item that ends a declined turn carries the provider's
//! refusal: its closed category and its explanation as bounded text. These
//! are the readers, first: the new member decodes and re-encodes to the same
//! value, an error written before word 5 still decodes unchanged, and the
//! member is refused as a present `null`, beside another code, and with a
//! category outside the set.
#![cfg(feature = "conv-rocket-app")]

use hv_contracts::conversation::rocket_app::*;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

/// Decode `value` as a `T` and encode it again: the value it encodes to, or
/// the decoder's refusal.
fn round_trip<T: Serialize + DeserializeOwned>(value: &Value) -> Result<Value, String> {
    let decoded: T = serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
    serde_json::to_value(&decoded).map_err(|e| e.to_string())
}

/// The error item's body that ends a declined turn.
fn declined(category: &str, explanation: Value) -> Value {
    json!({
        "code": "model_declined",
        "message": "The model provider declined this request.",
        "unresolved": null,
        "inference_refusal": null,
        "effect_change": null,
        "declined": { "category": category, "explanation": explanation },
    })
}

/// VIBE-3682 repair item 2: the error that ends a declined turn names the
/// provider's category, one value per word of the closed set, and keeps the
/// explanation as text.
#[test]
fn w5_a_declined_turn_names_its_category() {
    for category in [
        "cyber",
        "bio",
        "frontier_llm",
        "reasoning_extraction",
        "general_harms",
        "other",
        "unstated",
    ] {
        let value = declined(category, json!("The provider's safety check declined it."));
        match round_trip::<ErrorBody>(&value) {
            Ok(back) => assert_eq!(back, value, "{category}: re-encodes to the same value"),
            Err(refusal) => panic!(
                "OBSERVED the declined error with `{category}` refused ({refusal}); EXPECTED it decoded"
            ),
        }
    }
    let value = declined("unstated", Value::Null);
    let back = round_trip::<ErrorBody>(&value);
    assert_eq!(
        back.as_ref().ok(),
        Some(&value),
        "OBSERVED {back:?}; EXPECTED a refusal without an explanation decoded"
    );
}

/// The mixed-version case a word-5 reader meets: an error written before
/// word 5 decodes with no `declined` member and re-encodes byte for byte.
#[test]
fn w5_an_error_before_word_5_reencodes_unchanged() {
    let value = json!({
        "code": "stream_interrupted",
        "message": "The stream ended early.",
        "unresolved": null,
        "inference_refusal": null,
        "effect_change": null,
    });
    let back = round_trip::<ErrorBody>(&value).expect("an error before word 5 decodes");
    assert_eq!(back, value);
}

/// The member is absent-only and belongs to the declined end alone: a
/// present `null`, the member beside another code, and a category outside
/// the set are refused, each by its own rule.
#[test]
fn w5_a_declined_member_outside_its_end_is_refused() {
    let mut null = declined("cyber", Value::Null);
    null["declined"] = Value::Null;
    let refusal = round_trip::<ErrorBody>(&null).expect_err("a present null");
    assert!(
        !refusal.contains("unknown field"),
        "OBSERVED {refusal}; EXPECTED a present null refused as a value, not the member as unknown"
    );

    let mut other = declined("cyber", Value::Null);
    other["code"] = json!("stream_interrupted");
    let refusal = round_trip::<ErrorBody>(&other).expect_err("beside another code");
    assert!(
        refusal.contains("declined is present only on the model_declined error"),
        "OBSERVED {refusal}; EXPECTED the member refused beside another code by its own rule"
    );

    let unknown = declined("violence", Value::Null);
    let refusal = round_trip::<ErrorBody>(&unknown).expect_err("a category outside the set");
    assert!(
        refusal.contains("unknown variant `violence`"),
        "OBSERVED {refusal}; EXPECTED the closed category set to name the refused word"
    );
}
