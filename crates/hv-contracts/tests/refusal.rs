//! Golden and boundary tests for the contracts §8 refusal document.

use std::path::Path;

use hv_contracts::ident::OwnerCode;
use hv_contracts::refusal::RefusalDoc;
use serde_json::Value;

fn fixture(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/refusal")
        .join(name);
    serde_json::from_str(
        &std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{path:?}: {error}")),
    )
    .unwrap_or_else(|error| panic!("{path:?}: {error}"))
}

#[test]
fn a_refusal_with_an_owner_code_round_trips_as_a_golden() {
    let value = fixture("with-owner-code.json");
    let doc: RefusalDoc = serde_json::from_value(value.clone()).expect("the golden decodes");
    assert_eq!(
        doc.owner_code.as_ref().map(OwnerCode::as_str),
        Some("production_unreserved")
    );
    assert_eq!(
        serde_json::to_value(doc).expect("the document encodes"),
        value
    );
}

#[test]
fn an_absent_owner_code_is_none_and_stays_absent_on_serialize() {
    let value = fixture("without-owner-code.json");
    let doc: RefusalDoc = serde_json::from_value(value).expect("the golden decodes");
    assert_eq!(doc.owner_code, None);
    let encoded = serde_json::to_value(doc).expect("the document encodes");
    assert!(
        !encoded
            .as_object()
            .expect("the document is an object")
            .contains_key("owner_code")
    );
}

#[test]
fn null_and_malformed_owner_codes_are_refused() {
    for name in [
        "refused-owner-code-null.json",
        "refused-owner-code-too-long.json",
        "refused-owner-code-uppercase.json",
        "refused-owner-code-leading-digit.json",
        "refused-owner-code-hyphen.json",
        "refused-owner-code-space.json",
    ] {
        assert!(
            serde_json::from_value::<RefusalDoc>(fixture(name)).is_err(),
            "{name} decoded"
        );
    }
}

#[test]
fn owner_code_construction_uses_the_lowercase_snake_case_bound() {
    assert!(OwnerCode::new("a").is_ok());
    assert!(OwnerCode::new(&"a".repeat(64)).is_ok());
    assert!(OwnerCode::new(&"a".repeat(65)).is_err());
    for value in [
        "",
        "Production_unreserved",
        "1production_unreserved",
        "production-unreserved",
        "production unreserved",
    ] {
        assert!(OwnerCode::new(value).is_err(), "{value:?} was accepted");
    }
}
