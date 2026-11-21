//! Control command wire fixtures, refusal rules, and boundary checks.

use std::fmt::Debug;

use hv_contracts::control::{
    CONFIG_SHOW_SETTINGS_MAX, ConfigShowAnswer, ConfigShowArguments, OperationAuthority,
    OperationOutcome, OperationShowArguments, OperationStatus,
};
use hv_contracts::ident::{ID_MAX_BYTES, NAME_MAX_BYTES};
use hv_contracts::model::WireEnum;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

fn fixture(name: &str) -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/control")
        .join(name);
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn round_trip<T: DeserializeOwned + Serialize + PartialEq + Debug>(value: Value) {
    let decoded: T = serde_json::from_value(value.clone()).unwrap();
    let encoded = serde_json::to_value(&decoded).unwrap();
    assert_eq!(encoded, value);
    assert_eq!(serde_json::from_value::<T>(encoded).unwrap(), decoded);
}

#[test]
fn wire_fixtures_round_trip() {
    round_trip::<ConfigShowArguments>(fixture("config_show_arguments.json"));
    round_trip::<ConfigShowArguments>(json!({}));
    round_trip::<ConfigShowAnswer>(fixture("config_show_answer.json"));
    round_trip::<OperationShowArguments>(fixture("operation_show_arguments.json"));
    for name in ["applied", "refused", "not_applied", "unknown"] {
        round_trip::<OperationStatus>(fixture(&format!("{name}.json")));
    }
    let mut applied = fixture("applied.json");
    applied.as_object_mut().unwrap().remove("replayed_answer");
    applied
        .as_object_mut()
        .unwrap()
        .remove("receipt_window_ends_unix_ms");
    round_trip::<OperationStatus>(applied);
}

#[test]
fn refused_fixtures_fail_decode() {
    assert!(
        serde_json::from_value::<ConfigShowArguments>(fixture("refused/config_unknown.json"))
            .is_err()
    );
    assert!(
        serde_json::from_value::<OperationShowArguments>(fixture("refused/operation_null.json"))
            .is_err()
    );
    assert!(
        serde_json::from_value::<ConfigShowArguments>(fixture("refused/config_over_bound.json"))
            .is_err()
    );
    for name in [
        "code_over_bound",
        "status_unknown",
        "code_null",
        "refused_without_code",
        "applied_with_code",
        "unknown_with_answer",
        "answer_null",
        "window_null",
    ] {
        assert!(
            serde_json::from_value::<OperationStatus>(fixture(&format!("refused/{name}.json")))
                .is_err(),
            "{name}"
        );
    }
}

/// The answer says whether the stored settings layers were read, by a closed
/// word (VIBE-3588, truth first): `not_read` while the service answers the
/// registered defaults alone, `read` for the member that reads them. Any
/// other word, and a null, refuse.
#[test]
fn the_configuration_answer_says_by_a_closed_word_whether_stored_layers_were_read() {
    let answer = fixture("config_show_answer.json");
    assert_eq!(answer["stored_layers"], "not_read", "the fixture's word");
    round_trip::<ConfigShowAnswer>(answer.clone());
    let mut read = answer.clone();
    read["stored_layers"] = json!("read");
    round_trip::<ConfigShowAnswer>(read);
    for other in [
        json!("unknown"),
        json!(""),
        json!("NOT_READ"),
        Value::Null,
        json!(false),
    ] {
        let mut refused = answer.clone();
        refused["stored_layers"] = other.clone();
        assert!(
            serde_json::from_value::<ConfigShowAnswer>(refused).is_err(),
            "OBSERVED {other} decoded; EXPECTED the closed word refused"
        );
    }
}

#[test]
fn configuration_preserves_existing_nulls_and_requires_answer_members() {
    let args: ConfigShowArguments = serde_json::from_value(json!({"workspace": null})).unwrap();
    assert_eq!(args.workspace, None);
    let mut answer = fixture("config_show_answer.json");
    answer["workspace"] = Value::Null;
    answer["settings"][0]["scope"] = Value::Null;
    answer["settings"][0]["value"] = Value::Null;
    round_trip::<ConfigShowAnswer>(answer.clone());
    for name in ["revision", "workspace", "stored_layers", "settings"] {
        let mut missing = answer.clone();
        missing.as_object_mut().unwrap().remove(name);
        assert!(
            serde_json::from_value::<ConfigShowAnswer>(missing).is_err(),
            "{name}"
        );
    }
    for name in ["key", "value", "scope", "revision"] {
        let mut missing = answer.clone();
        missing["settings"][0].as_object_mut().unwrap().remove(name);
        assert!(
            serde_json::from_value::<ConfigShowAnswer>(missing).is_err(),
            "{name}"
        );
    }
    answer["settings"][0]["extra"] = json!(true);
    assert!(serde_json::from_value::<ConfigShowAnswer>(answer).is_err());
}

#[test]
fn every_outcome_checks_code_and_replayed_answer() {
    assert_eq!(
        OperationOutcome::ALL
            .iter()
            .map(|v| v.wire())
            .collect::<Vec<_>>(),
        ["applied", "refused", "not_applied", "unknown"]
    );
    assert_eq!(
        OperationAuthority::ALL
            .iter()
            .map(|v| v.wire())
            .collect::<Vec<_>>(),
        ["service", "host"]
    );
    for outcome in OperationOutcome::ALL {
        for code in [false, true] {
            for replay in [false, true] {
                let mut value = fixture("unknown.json");
                value["outcome"] = json!(outcome.wire());
                if code {
                    value["code"] = json!("revision_conflict");
                }
                if replay {
                    value["replayed_answer"] = json!({"revision": 1});
                }
                let valid = (*outcome == OperationOutcome::Refused) == code
                    && (!replay || *outcome == OperationOutcome::Applied);
                assert_eq!(
                    serde_json::from_value::<OperationStatus>(value).is_ok(),
                    valid,
                    "{outcome} code={code} replay={replay}"
                );
            }
        }
    }
    let mut value = fixture("unknown.json");
    value["outcome"] = json!("pending");
    assert!(serde_json::from_value::<OperationStatus>(value).is_err());
    let mut value = fixture("unknown.json");
    value["authority"] = json!("client");
    assert!(serde_json::from_value::<OperationStatus>(value).is_err());
}

#[test]
fn bounded_values_accept_the_limit_and_refuse_one_over() {
    round_trip::<ConfigShowArguments>(json!({"workspace": "w".repeat(ID_MAX_BYTES)}));
    assert!(
        serde_json::from_value::<ConfigShowArguments>(
            json!({"workspace": "w".repeat(ID_MAX_BYTES + 1)})
        )
        .is_err()
    );
    let mut refused = fixture("refused.json");
    refused["code"] = json!("r".repeat(NAME_MAX_BYTES));
    round_trip::<OperationStatus>(refused.clone());
    refused["code"] = json!("r".repeat(NAME_MAX_BYTES + 1));
    assert!(serde_json::from_value::<OperationStatus>(refused).is_err());
    let mut answer = fixture("config_show_answer.json");
    let entry = answer["settings"][0].clone();
    answer["settings"] = json!(vec![entry.clone(); CONFIG_SHOW_SETTINGS_MAX]);
    round_trip::<ConfigShowAnswer>(answer.clone());
    answer["settings"].as_array_mut().unwrap().push(entry);
    assert!(serde_json::from_value::<ConfigShowAnswer>(answer).is_err());
    let mut answer = fixture("config_show_answer.json");
    answer["settings"][0]["key"] = json!(format!(
        "{}.{}.{}.{}",
        "a".repeat(48),
        "b".repeat(48),
        "c".repeat(48),
        "d".repeat(13)
    ));
    round_trip::<ConfigShowAnswer>(answer.clone());
    answer["settings"][0]["key"] = json!("a".repeat(hv_contracts::settings::KEY_MAX_CHARS + 1));
    assert!(serde_json::from_value::<ConfigShowAnswer>(answer).is_err());
    let mut status = fixture("unknown.json");
    status["receipt_window_ends_unix_ms"] = json!(u64::MAX);
    round_trip::<OperationStatus>(status.clone());
    status["receipt_window_ends_unix_ms"] = json!(-1);
    assert!(serde_json::from_value::<OperationStatus>(status).is_err());
}

#[test]
fn every_document_refuses_unknown_members() {
    let mut arguments = fixture("operation_show_arguments.json");
    arguments["extra"] = json!(true);
    assert!(serde_json::from_value::<OperationShowArguments>(arguments).is_err());
    let mut answer = fixture("config_show_answer.json");
    answer["extra"] = json!(true);
    assert!(serde_json::from_value::<ConfigShowAnswer>(answer).is_err());
}

#[test]
fn retained_answers_keep_each_non_null_json_kind() {
    for answer in [
        json!({}),
        json!([]),
        json!("answer"),
        json!(0),
        json!(false),
    ] {
        let mut status = fixture("applied.json");
        status["replayed_answer"] = answer;
        status["receipt_window_ends_unix_ms"] = json!(0);
        round_trip::<OperationStatus>(status);
    }
}
