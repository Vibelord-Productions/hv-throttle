//! The upload contract (row 5c-18; the coordinator's fold D1 to D6): a reference, never bytes; one outcome
//! per dropped file with a closed refusal word; the attachment facts as one closed word.

use hv_contracts::model::WireEnum;
use hv_contracts::upload::{AttachmentFact, UploadOutcome, UploadRef, UploadRefusal};
use serde_json::{Value, json};

const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn reference() -> Value {
    json!({"id": "up-1", "name": "u-0001.png", "media_type": "image/png", "bytes": 42, "sha256": SHA})
}

fn with(mut v: Value, key: &str, value: Value) -> Value {
    v[key] = value;
    v
}

#[test]
fn a_reference_is_a_product_name_a_size_and_a_digest_and_refuses_any_other_member() {
    let read: UploadRef = serde_json::from_value(reference()).expect("a whole reference reads");
    assert_eq!(
        serde_json::to_value(&read).unwrap(),
        reference(),
        "it writes back the same members"
    );
    for (why, bad) in [
        (
            "a name the product did not make",
            with(reference(), "name", json!("../notes.txt")),
        ),
        ("a hidden name", with(reference(), "name", json!(".env"))),
        (
            "a name with a space",
            with(reference(), "name", json!("my notes.txt")),
        ),
        (
            "a digest in capitals",
            with(reference(), "sha256", json!(SHA.to_uppercase())),
        ),
        (
            "a short digest",
            with(reference(), "sha256", json!(&SHA[..63])),
        ),
        ("an empty copy", with(reference(), "bytes", json!(0))),
        ("an id that climbs", with(reference(), "id", json!("../x"))),
        ("an id with a slash", with(reference(), "id", json!("a/b"))),
        ("a hidden id", with(reference(), "id", json!(".env"))),
        (
            "a name that reads as an option",
            with(reference(), "name", json!("-rf")),
        ),
        (
            "an id that reads as an option",
            with(reference(), "id", json!("-rf")),
        ),
        (
            "the bytes themselves",
            with(reference(), "data", json!("aGVsbG8=")),
        ),
    ] {
        assert!(
            serde_json::from_value::<UploadRef>(bad).is_err(),
            "{why} must be refused"
        );
    }
}

#[test]
fn an_outcome_is_stored_with_its_reference_or_refused_with_its_word_never_both() {
    let stored =
        json!({"dropped": "holiday photo.png", "outcome": "stored", "upload": reference()});
    let refused = json!({"dropped": "big.iso", "outcome": "refused", "refusal": "too_large"});
    let s: UploadOutcome = serde_json::from_value(stored.clone()).expect("a stored outcome reads");
    let r: UploadOutcome =
        serde_json::from_value(refused.clone()).expect("a refused outcome reads");
    assert_eq!(serde_json::to_value(&s).unwrap(), stored);
    assert_eq!(serde_json::to_value(&r).unwrap(), refused);
    assert_eq!(
        s.dropped().as_str(),
        "holiday photo.png",
        "the dropped name is kept as data"
    );
    for (why, bad) in [
        (
            "stored without its reference",
            json!({"dropped": "a", "outcome": "stored"}),
        ),
        (
            "stored with a refusal",
            json!({"dropped": "a", "outcome": "stored", "upload": reference(), "refusal": "too_large"}),
        ),
        (
            "refused without its word",
            json!({"dropped": "a", "outcome": "refused"}),
        ),
        (
            "refused with a reference",
            json!({"dropped": "a", "outcome": "refused", "refusal": "too_large", "upload": reference()}),
        ),
        (
            "an outcome word of its own",
            json!({"dropped": "a", "outcome": "partial", "upload": reference()}),
        ),
        (
            "an unknown member",
            json!({"dropped": "a", "outcome": "refused", "refusal": "too_large", "path": "/tmp/a"}),
        ),
    ] {
        assert!(
            serde_json::from_value::<UploadOutcome>(bad).is_err(),
            "{why} must be refused"
        );
    }
}

#[test]
fn the_refusal_and_the_fact_are_closed_words_in_this_order() {
    let refusals: Vec<&str> = UploadRefusal::ALL.iter().map(|w| w.wire()).collect();
    assert_eq!(
        refusals,
        [
            "too_large",
            "too_many",
            "place_full",
            "kind_refused",
            "not_the_input_holder",
            "other_machine",
            "interrupted"
        ]
    );
    let facts: Vec<&str> = AttachmentFact::ALL.iter().map(|w| w.wire()).collect();
    assert_eq!(
        facts,
        [
            "received",
            "prepared",
            "authorized",
            "bound",
            "used_as_input"
        ]
    );
    assert!(
        serde_json::from_value::<UploadRefusal>(json!("quota")).is_err(),
        "a refusal word of its own is refused"
    );
    assert!(
        serde_json::from_value::<AttachmentFact>(json!("seen")).is_err(),
        "a fact word of its own is refused"
    );
}
