//! Contract vectors for the Lanes and Throttle installation probe rows.
//!
//! The rows are owner fixtures. Reactor will compose them into `hyper doctor`
//! after each owner has a qualified probe producer.

use hv_contracts::installation::{DoctorState, migration::ProbeRow};

const FIXTURE: &str = include_str!("fixtures/installation/probe/credential-census.json");

fn rows() -> Vec<ProbeRow> {
    serde_json::from_str(FIXTURE).expect("credential-census fixture decodes as ProbeRow values")
}

fn option_text(value: &Option<impl AsRef<str>>) -> Option<&str> {
    value.as_ref().map(AsRef::as_ref)
}

fn assert_row(row: &ProbeRow, expected: serde_json::Value) {
    assert_eq!(
        serde_json::to_value(row).expect("serialize expected probe row"),
        expected
    );
}

#[test]
fn credential_rows_round_trip_byte_for_byte() {
    let decoded = rows();
    let encoded = serde_json::to_string(&decoded).expect("serialize credential-census rows");
    assert_eq!(encoded.as_bytes(), FIXTURE.as_bytes());
}

#[test]
fn credential_row_ids_are_kebab_names_and_sections_hold_dots() {
    let decoded = rows();
    assert_eq!(decoded.len(), 7);
    for row in &decoded {
        let id = row.id.as_str();
        assert!(!id.is_empty());
        assert!(
            id.split('-').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            }),
            "probe row id must be a kebab name: {id}"
        );
        assert!(row.section.as_str() == "lanes" || row.section.as_str() == "inference.custody");
    }
    assert_eq!(
        decoded
            .iter()
            .filter(|row| row.section.as_str() == "inference.custody")
            .count(),
        4
    );
}

#[test]
fn lanes_rows_pin_the_owner_fixture_values() {
    let decoded = rows();
    let lanes = decoded
        .iter()
        .filter(|row| row.section.as_str() == "lanes")
        .collect::<Vec<_>>();
    assert_eq!(lanes.len(), 3);
    assert_row(
        lanes[0],
        serde_json::json!({
            "id": "credential-census",
            "section": "lanes",
            "state": "ok",
            "desired": "no forbidden inference credentials in Lanes",
            "installed": null,
            "observed": "credential names: 0; token files: 0",
            "usable": "yes",
            "evidence": [],
            "required_for_readiness": true,
            "compositions": []
        }),
    );
    assert_row(
        lanes[1],
        serde_json::json!({
            "id": "credential-census",
            "section": "lanes",
            "state": "blocked",
            "desired": "no forbidden inference credentials in Lanes",
            "installed": null,
            "observed": "credential names: 1; token files: 1",
            "usable": null,
            "evidence": ["ANTHROPIC_API_KEY", "~/.lz/throttle-token"],
            "required_for_readiness": true,
            "compositions": []
        }),
    );
    assert_row(
        lanes[2],
        serde_json::json!({
            "id": "credential-census",
            "section": "lanes",
            "state": "unknown",
            "desired": "no forbidden inference credentials in Lanes",
            "installed": null,
            "observed": "credential census unreadable",
            "usable": null,
            "evidence": ["process-environment", "token-file"],
            "required_for_readiness": true,
            "compositions": []
        }),
    );
}

#[test]
fn throttle_rows_pin_the_agreed_custody_shape() {
    let decoded = rows();
    let throttle = decoded
        .iter()
        .filter(|row| row.section.as_str() == "inference.custody")
        .collect::<Vec<_>>();
    assert_eq!(throttle.len(), 4);
    assert_row(
        throttle[0],
        serde_json::json!({
            "id": "credential-custody",
            "section": "inference.custody",
            "state": "ok",
            "desired": "hv-inferenced custody",
            "installed": null,
            "observed": "custody: 2 accounts, 0 stray sources",
            "usable": "yes",
            "evidence": [],
            "required_for_readiness": true,
            "compositions": []
        }),
    );
    assert_row(
        throttle[1],
        serde_json::json!({
            "id": "credential-custody",
            "section": "inference.custody",
            "state": "degraded",
            "desired": "hv-inferenced custody",
            "installed": null,
            "observed": "custody: 2 accounts, 1 stray sources",
            "usable": null,
            "evidence": ["~/.config/anthropic/auth.json"],
            "required_for_readiness": true,
            "compositions": []
        }),
    );
    assert_row(
        throttle[2],
        serde_json::json!({
            "id": "credential-custody",
            "section": "inference.custody",
            "state": "blocked",
            "desired": "hv-inferenced custody",
            "installed": null,
            "observed": "custody: 2 accounts, 1 stray sources",
            "usable": null,
            "evidence": ["ANTHROPIC_API_KEY", "~/.config/openai/auth.json"],
            "required_for_readiness": true,
            "compositions": []
        }),
    );
    assert_row(
        throttle[3],
        serde_json::json!({
            "id": "credential-custody",
            "section": "inference.custody",
            "state": "unknown",
            "desired": "hv-inferenced custody",
            "installed": null,
            "observed": "custody socket unreadable",
            "usable": null,
            "evidence": ["hv-inferenced.sock"],
            "required_for_readiness": true,
            "compositions": []
        }),
    );
}

/// These are the value prefixes used by the existing Lanes credential census
/// vectors (`crates/lanes-runtime/src/adapters/tmux/argv.rs`) and its
/// `Bearer ` finding (`crates/lanes-protocol/tests/inference_credential_census.rs`).
const VALUE_PREFIXES: [&str; 4] = ["Bearer ", "sk-ant-", "sk-proj-", "throttle_owner_bearer_"];

#[test]
fn evidence_contains_names_only_and_usable_yes_is_ok_only() {
    for row in rows() {
        for evidence in &row.evidence {
            let value = evidence.as_str();
            assert!(
                !VALUE_PREFIXES
                    .iter()
                    .any(|prefix| value.starts_with(prefix)),
                "probe evidence must not contain a credential value: {value}"
            );
            assert!(!value.contains('='));
            assert!(value.chars().all(|character| !character.is_whitespace()));
        }
        if option_text(&row.usable) == Some("yes") {
            assert_eq!(row.state, DoctorState::Ok, "only an Ok row is usable");
        }
    }
}
