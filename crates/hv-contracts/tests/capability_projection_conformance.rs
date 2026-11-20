//! Conformance fixtures for capability registry generation validation.

use std::fs;
use std::path::PathBuf;

use hv_contracts::ident::{BoundedVec, Id, Revision};
use hv_contracts::registry::{
    CapabilitySnapshot, GenerationState, PackageRevision, resolve_generation_state,
};

fn fixture(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/capability_projection")
        .join(name);
    fs::read_to_string(path).expect("capability registry conformance fixture")
}

#[test]
fn two_defaults_fixture_is_refused_and_names_the_package() {
    let bytes = fixture("two_defaults_refused.json");
    let value: serde_json::Value = serde_json::from_str(&bytes).expect("fixture JSON");
    assert_eq!(
        serde_json::to_string(&value).expect("canonical fixture"),
        bytes.trim()
    );
    let error = serde_json::from_str::<CapabilitySnapshot>(&bytes)
        .expect_err("fixture with two defaults must be refused");
    assert!(error.to_string().contains("ai.same"));
    println!("observation: two-defaults conformance fixture is refused for ai.same");
}

#[test]
fn precedence_fixture_checks_all_six_pairs() {
    let bytes = fixture("precedence.json");
    let value: serde_json::Value = serde_json::from_str(&bytes).expect("fixture JSON");
    assert_eq!(
        serde_json::to_string(&value).expect("canonical fixture"),
        bytes.trim()
    );
    let cases = value.as_array().expect("precedence cases");
    assert_eq!(cases.len(), 6);
    for case in cases {
        let sources = case["sources"].as_array().expect("sources");
        let states = sources
            .iter()
            .map(|state| match state.as_str().expect("state") {
                "published_default" => GenerationState::PublishedDefault,
                "run_adopted" => GenerationState::RunAdopted,
                "retired" => GenerationState::Retired,
                "revoked" => GenerationState::Revoked,
                word => panic!("unknown generation word {word}"),
            })
            .collect::<Vec<_>>();
        let expected = match case["resolved"].as_str().expect("resolved") {
            "published_default" => GenerationState::PublishedDefault,
            "run_adopted" => GenerationState::RunAdopted,
            "retired" => GenerationState::Retired,
            "revoked" => GenerationState::Revoked,
            word => panic!("unknown generation word {word}"),
        };
        assert_eq!(resolve_generation_state(&states), Some(expected));
    }
    println!("observation: precedence conformance fixture resolves all six pairs");
}

#[allow(dead_code)]
fn _wire_types_remain_linked() {
    let _ = (
        BoundedVec::<PackageRevision, 128>::empty(),
        Id::new("workspace"),
        Revision(1),
    );
}
