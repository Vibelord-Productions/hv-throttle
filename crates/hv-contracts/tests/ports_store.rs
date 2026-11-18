//! Store-port wire bounds: page cardinality and opaque fact body bytes.

use std::fmt::Debug;
use std::fs;
use std::path::PathBuf;

use hv_contracts::ports::store::{FACT_MAX_BYTES_CEILING, OUTBOX_PAGE_MAX_FACTS, OutboxPage};
use serde::de::DeserializeOwned;

fn fixture(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/ports/store/refused")
        .join(name);
    fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn refused<T: DeserializeOwned + Debug>(name: &str) -> String {
    serde_json::from_str::<T>(&fixture(name))
        .expect_err("the over-bound store fixture must be refused")
        .to_string()
}

#[test]
fn an_outbox_page_refuses_the_fact_count_above_its_wire_bound() {
    let error = refused::<OutboxPage>("outbox_page.too_many_facts.json");
    assert!(
        error.contains(&OUTBOX_PAGE_MAX_FACTS.to_string()),
        "{error}"
    );
}

#[test]
fn an_outbox_fact_refuses_a_body_above_the_wire_ceiling() {
    let error = refused::<OutboxPage>("outbox_fact.body_over_ceiling.json");
    assert!(
        error.contains(&FACT_MAX_BYTES_CEILING.to_string()),
        "{error}"
    );
}

#[test]
fn store_creation_accepts_only_32_lowercase_hex_characters() {
    use hv_contracts::ports::store::StoreCreation;
    let valid = "0123456789abcdef0123456789abcdef";
    assert_eq!(StoreCreation::new(valid).unwrap().as_str(), valid);
    for invalid in [
        "a".repeat(31),
        "a".repeat(33),
        "A".repeat(32),
        "g".repeat(32),
    ] {
        assert!(StoreCreation::new(&invalid).is_err());
        assert!(serde_json::from_value::<StoreCreation>(serde_json::json!(invalid)).is_err());
    }
}

#[test]
fn store_identity_round_trip_requires_creation_and_refuses_unknown_fields() {
    use hv_contracts::ports::store::StoreIdentity;
    let value = serde_json::json!({
        "store_id": "control-store", "creation": "0123456789abcdef0123456789abcdef",
        "incarnation": 1, "owner_epoch": 1
    });
    let identity: StoreIdentity = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(identity).unwrap(), value);
    let mut missing = value.clone();
    missing.as_object_mut().unwrap().remove("creation");
    assert!(serde_json::from_value::<StoreIdentity>(missing).is_err());
    let mut unknown = value;
    unknown["extra"] = serde_json::json!(1);
    assert!(serde_json::from_value::<StoreIdentity>(unknown).is_err());
}
