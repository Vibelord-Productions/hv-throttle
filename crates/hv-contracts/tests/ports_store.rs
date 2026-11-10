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
