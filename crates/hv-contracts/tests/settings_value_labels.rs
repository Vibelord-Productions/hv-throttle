//! LNS-FR-27 / lanes-directory-15: choice labels describe values, never replace them.
use hv_contracts::settings::{Registry, RegistryDocument, RegistryError, RegistryLoadError};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

fn descriptor(kind: &str) -> Value {
    let collection = kind != "choice";
    let mut descriptor = json!({
        "key": "example.display.mode", "owner": "example",
        "summary": "The display mode.",
        "type": {"kind": kind, "values": ["off", "local", "all"]},
        "unit": "none", "default": if collection { json!(["local"]) } else { json!("local") },
        "scopes": ["account"], "merge": "replace", "guard": "none",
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

/// The file that defines the member and its checks.
const THE_TYPE: &str = "crates/hv-contracts/src/settings.rs";

/// Whether any object of the document has a `value_labels` member, at any
/// depth: a registry lists its descriptors under `settings`, and a Lanes
/// manifest nests each one under `descriptor`.
fn carries_labels(document: &Value) -> bool {
    match document {
        Value::Object(members) => {
            members.contains_key("value_labels") || members.values().any(carries_labels)
        }
        Value::Array(items) => items.iter().any(carries_labels),
        _ => false,
    }
}

/// Whether source text writes the member: a JSON key in a literal, a struct
/// field set to `Some`, or an assignment of `Some`. A read matches none.
fn writes_the_member(source: &str) -> bool {
    source.contains("\"value_labels\"")
        || source.contains("value_labels: Some")
        || source.contains("value_labels = Some")
}

/// Rust source that ships: under a `src` directory and outside the tests.
/// The file that defines the member is the one place that names it.
fn product_source(file: &Path) -> bool {
    let within = |name: &str| file.components().any(|part| part.as_os_str() == name);
    file.extension().is_some_and(|kind| kind == "rs")
        && within("src")
        && !within("tests")
        && !file.ends_with("tests.rs")
        && file != Path::new(THE_TYPE)
}

/// Every `.json` and `.rs` file of the checkout, relative to its root.
/// Hidden directories, build output, installed packages and symbolic links
/// are not read.
fn source_files(root: &Path, dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("a directory of the checkout") {
        let entry = entry.expect("a directory entry");
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let kind = entry.file_type().expect("a file type");
        if kind.is_dir() {
            if !name.starts_with('.') && name != "target" && name != "node_modules" {
                source_files(root, &entry.path(), found);
            }
        } else if kind.is_file() && (name.ends_with(".json") || name.ends_with(".rs")) {
            let path = entry.path();
            let relative = path.strip_prefix(root).expect("under the root");
            found.push(relative.to_path_buf());
        }
    }
}

/// The gate on the first use (coordinator ruling, 15 November 2026).
/// `SettingDescriptor` refuses unknown fields, so a build older than this
/// member refuses the whole document of a descriptor that carries
/// `value_labels`. Until the tolerant readers of VIBE-3082 1.1 are installed,
/// or integration records that a settings descriptor never reaches a build
/// older than its writer, no JSON document in the tree carries the member and
/// no shipped source writes it. The tests above build theirs in memory.
#[test]
fn no_descriptor_in_the_tree_carries_value_labels() {
    let nested = json!({"settings": [{"descriptor": {"value_labels": {}}}]});
    let prose = json!({"statement": "`value_labels` is a member"});
    assert!(carries_labels(&nested) && !carries_labels(&prose));
    assert!(writes_the_member("row[\"value_labels\"] = labels;"));
    assert!(!writes_the_member("let l = row.value_labels.as_ref();"));
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    source_files(&root, &root, &mut files);
    for known in [
        THE_TYPE,
        "crates/hv-engine/settings/rocket-engine.settings.json",
        "crates/hv-contracts/tests/fixtures/lanes.settings.json",
        "docs/contracts/hypervibe-service/settings-registry.json",
    ] {
        assert!(
            files.iter().any(|file| file == Path::new(known)),
            "the scan missed {known}"
        );
    }
    let mut found = Vec::new();
    for file in &files {
        let text = fs::read(root.join(file)).expect("a source file");
        let text = String::from_utf8_lossy(&text);
        let name = file.display();
        if file.extension().is_some_and(|kind| kind == "json") {
            if text.contains("value_labels") {
                match serde_json::from_str::<Value>(&text) {
                    Ok(document) if !carries_labels(&document) => {}
                    Ok(_) => found.push(format!("{name}: a descriptor carries value_labels")),
                    Err(error) => found.push(format!("{name}: unreadable JSON ({error})")),
                }
            }
        } else if product_source(file) && writes_the_member(&text) {
            found.push(format!("{name}: the source writes value_labels"));
        }
    }
    found.sort();
    assert!(
        found.is_empty(),
        "value_labels is gated until the tolerant readers of VIBE-3082 1.1 are installed:\n{}",
        found.join("\n")
    );
}
