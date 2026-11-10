//! LNS-FR-27 / lanes-directory-15: choice labels describe values, never replace them.
use hv_contracts::settings::{Registry, RegistryDocument, RegistryError, RegistryLoadError};
use serde_json::{Value, json};

fn descriptor(kind: &str) -> Value {
    let collection = kind != "choice";
    let mut descriptor = json!({
        "key": "example.display.mode", "owner": "example",
        "summary": "The display mode.",
        "type": {"kind": kind, "values": ["off", "local", "all"]},
        "unit": "none", "default": if collection { json!(["local"]) } else { json!("local") },
        "scopes": ["account"], "merge": "replace",
        "value_labels": {"off": "Hidden", "local": "This workspace", "all": "All workspaces"}
    });
    if kind == "choice_list" {
        descriptor["type"]["max_items"] = json!(2);
    }
    descriptor
}

fn load(descriptor: Value) -> Result<Registry, RegistryLoadError> {
    Registry::from_json(
        &json!({"schema": "hypervibe.settings-registry/1", "settings": [descriptor]}).to_string(),
    )
}

fn refused(descriptor: Value, offending: &str, reason: &str) {
    match load(descriptor) {
        Err(RegistryLoadError::Registry(RegistryError::Descriptor { key, error })) => {
            assert_eq!(key.as_str(), "example.display.mode");
            let message = error.to_string();
            assert!(message.contains("value_labels"), "{message}");
            assert!(message.contains(offending), "{message}");
            assert!(message.contains(reason), "{message}");
        }
        other => panic!("expected descriptor refusal for {offending}: {other:?}"),
    }
}

#[test]
fn exact_choice_labels_round_trip_and_absence_stays_absent() {
    for kind in ["choice", "choice_set", "choice_list"] {
        let labelled = descriptor(kind);
        let registry = load(labelled.clone()).unwrap();
        let encoded = serde_json::to_value(registry.get("example.display.mode").unwrap()).unwrap();
        assert_eq!(encoded, labelled);
        let document: RegistryDocument = serde_json::from_value(json!({
            "schema": "hypervibe.settings-registry/1", "settings": [encoded]
        }))
        .unwrap();
        assert_eq!(Registry::from_document(document).unwrap(), registry);
        let mut plain = labelled;
        plain.as_object_mut().unwrap().remove("value_labels");
        let registry = load(plain.clone()).unwrap();
        assert_eq!(
            serde_json::to_value(registry.get("example.display.mode").unwrap()).unwrap(),
            plain
        );
    }
}

#[test]
fn missing_and_extra_keys_and_non_choice_types_are_descriptor_refusals() {
    for kind in ["choice", "choice_set", "choice_list"] {
        let mut missing = descriptor(kind);
        missing["value_labels"]
            .as_object_mut()
            .unwrap()
            .remove("local");
        refused(missing, "local", "missing");
        let mut extra = descriptor(kind);
        extra["value_labels"]["other"] = json!("Other");
        refused(extra, "other", "extra");
    }
    let mut boolean = descriptor("choice");
    boolean["type"] = json!({"kind": "bool"});
    boolean["default"] = json!(true);
    refused(boolean, "example.display.mode", "choice");
}

#[test]
fn labels_obey_display_text_bounds_in_characters() {
    for kind in ["choice", "choice_set", "choice_list"] {
        for label in ["x".to_owned(), "é".repeat(64)] {
            let mut valid = descriptor(kind);
            valid["value_labels"]["local"] = json!(label);
            assert!(load(valid).is_ok());
        }
        for (label, reason) in [
            (String::new(), "empty"),
            ("   ".into(), "empty"),
            ("x".repeat(65), "long"),
            ("é".repeat(65), "long"),
            ("line\nbreak".into(), "control"),
            ("tab\there".into(), "control"),
            ("delete\u{7f}".into(), "control"),
            ("c1\u{85}".into(), "control"),
        ] {
            let mut invalid = descriptor(kind);
            invalid["value_labels"]["local"] = json!(label);
            refused(invalid, "local", reason);
        }
    }
}

#[test]
fn present_null_is_refused() {
    let mut invalid = descriptor("choice");
    invalid["value_labels"] = Value::Null;
    assert!(matches!(load(invalid), Err(RegistryLoadError::Json(_))));
}

#[test]
fn labels_leave_choice_list_order_and_item_validation_unchanged() {
    let registry = load(descriptor("choice_list")).unwrap();
    let labelled = registry.get("example.display.mode").unwrap();
    let mut plain = descriptor("choice_list");
    plain.as_object_mut().unwrap().remove("value_labels");
    let plain_registry = load(plain).unwrap();
    let plain = plain_registry.get("example.display.mode").unwrap();
    for value in [json!([]), json!(["all", "off"]), json!(["off", "all"])] {
        assert_eq!(labelled.check_value(&value), Ok(()));
        assert_eq!(labelled.check_value(&value), plain.check_value(&value));
    }
    for value in [
        json!(["off", "local", "all"]),
        json!(["off", "off"]),
        json!(["unknown"]),
        json!(["Hidden"]),
    ] {
        assert!(labelled.check_value(&value).is_err(), "{value}");
        assert_eq!(labelled.check_value(&value), plain.check_value(&value));
    }
    let mut ordered = descriptor("choice_list");
    ordered["default"] = json!(["all", "off"]);
    assert_eq!(
        load(ordered)
            .unwrap()
            .get("example.display.mode")
            .unwrap()
            .default,
        json!(["all", "off"])
    );
}
