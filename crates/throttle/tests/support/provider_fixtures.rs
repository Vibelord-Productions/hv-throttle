//! Integration-test loader for the provenance-carrying provider fixture
//! corpus (`tests/fixtures/provider/**`, 0.3.2-A).
//!
//! Each integration test file is its own crate; include this loader with
//! `#[path = "support/provider_fixtures.rs"] mod provider_fixtures;` so a
//! self-contained suite can take its header NAMES from the corpus (never from
//! an inline literal) while re-anchoring clock-relative VALUES to its own now.
//! The compiled corpus gate (`src/provider/fixture_corpus.rs`, PR unit tier)
//! owns schema, drop-control, and impossible-shape enforcement.

/// Header `(name, value)` pairs from a corpus envelope, with per-name value
/// overrides (typically resets re-anchored to the test's clock). Names always
/// come from the corpus.
pub fn corpus_header_pairs(
    envelope_json: &str,
    overrides: &[(&str, String)],
) -> Vec<(String, String)> {
    let envelope: serde_json::Value =
        serde_json::from_str(envelope_json).expect("provider fixture envelope parses");
    envelope["headers"]
        .as_array()
        .expect("headers array")
        .iter()
        .map(|entry| {
            let name = entry["name"].as_str().expect("header name").to_owned();
            let value = overrides
                .iter()
                .find(|(k, _)| *k == name.as_str())
                .map(|(_, v)| v.clone())
                .unwrap_or_else(|| entry["value"].as_str().expect("header value").to_owned());
            (name, value)
        })
        .collect()
}
