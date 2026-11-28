//! Bless and compare the projection facts export through a managed job.
//! `HV_SCHEMA_OUT` copies the generated file under `<out>/projection-facts/`.

use std::fs;
use std::path::{Path, PathBuf};

use hv_contracts::projection_facts::{PROJECTION_ACTIONS_MAX, schema};
use hv_contracts::schema::{DIALECT, render};
use serde_json::json;

fn export_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("schema/projection-facts")
}

fn write(dir: &Path, text: &str) {
    fs::create_dir_all(dir).expect("create the projection facts export directory");
    fs::write(dir.join(schema::FILE_NAME), text).expect("write the projection facts schema");
}

#[test]
fn checked_in_projection_facts_export_matches_the_generated_schema() {
    let dir = export_dir();
    let expected = render(&schema::document());
    let path = dir.join(schema::FILE_NAME);
    let found_before = fs::read_to_string(&path).ok();
    let differed = found_before.as_deref() != Some(expected.as_str());
    let mode = if std::env::var_os("HV_SCHEMA_BLESS").is_some() {
        "bless"
    } else {
        "check"
    };
    eprintln!("projection facts schema: mode={mode} differed={differed}");
    if std::env::var_os("HV_SCHEMA_BLESS").is_some() {
        write(&dir, &expected);
    }
    if let Some(out) = std::env::var_os("HV_SCHEMA_OUT") {
        write(&Path::new(&out).join("projection-facts"), &expected);
    }
    let found = fs::read_to_string(path)
        .expect("projection facts schema missing; bless with HV_SCHEMA_BLESS=1");
    assert_eq!(
        found, expected,
        "projection facts schema drift; bless with HV_SCHEMA_BLESS=1"
    );
    let mut names: Vec<_> = fs::read_dir(&dir)
        .expect("read the export directory")
        .map(|entry| entry.expect("schema entry").file_name())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [std::ffi::OsString::from(schema::FILE_NAME)],
        "stale projection facts schema files"
    );
}

#[test]
fn projection_facts_export_metadata_and_list_bounds_follow_the_contract() {
    let document = schema::document();
    assert_eq!(document["$schema"], DIALECT);
    assert_eq!(document["$id"], schema::FILE_NAME);
    assert_eq!(
        document["properties"]["schema"]["const"],
        "hypervibe.projection-facts/1"
    );
    assert_eq!(
        document["properties"]["actions"]["maxItems"],
        json!(PROJECTION_ACTIONS_MAX)
    );
    let reasons = &document["properties"]["coverage"]["properties"]["reason"]["enum"];
    assert_eq!(
        reasons,
        &json!(hv_contracts::projection_facts::reason_words())
    );
}

#[test]
fn every_projection_facts_string_has_an_alphabet_and_byte_bound() {
    fn check(schema: &serde_json::Value) {
        if schema["type"] == "string" {
            let alphabet = schema["x-lanes-alphabet"].as_str().unwrap_or_default();
            assert!(alphabet == "token" || alphabet == "text", "{schema}");
            let bytes = schema["x-lanes-max-bytes"]
                .as_u64()
                .expect("string byte bound");
            assert!(bytes > 0, "{schema}");
            assert_eq!(schema["maxLength"], bytes, "{schema}");
        }
        if let Some(properties) = schema["properties"].as_object() {
            for member in properties.values() {
                check(member);
            }
        }
        if let Some(items) = schema.get("items") {
            check(items);
        }
    }
    check(&schema::document());
}

/// The schema's members are the encoder's (VIBE-3861 section 6: exporter, schema and runtime agree): the golden with
/// every optional member written has exactly the schema's properties at every level, and the golden with none has
/// exactly the required members.
#[test]
fn the_schema_members_are_the_encoders_members() {
    fn keys(value: &serde_json::Value) -> Vec<String> {
        let mut keys: Vec<String> = value
            .as_object()
            .expect("an object")
            .keys()
            .cloned()
            .collect();
        keys.sort();
        keys
    }
    fn names(value: &serde_json::Value) -> Vec<String> {
        let mut names: Vec<String> = match value {
            serde_json::Value::Object(map) => map.keys().cloned().collect(),
            serde_json::Value::Array(items) => items
                .iter()
                .map(|item| item.as_str().expect("a name").to_owned())
                .collect(),
            other => panic!("properties or required, got {other}"),
        };
        names.sort();
        names
    }
    let golden = |file: &str| -> serde_json::Value {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/projection_facts")
            .join(file);
        serde_json::from_slice(&fs::read(path).expect("read a golden")).expect("a JSON golden")
    };
    let document = schema::document();
    let properties = &document["properties"];
    let full = golden("withheld-actions.json");
    assert_eq!(keys(&full), names(properties));
    assert_eq!(
        keys(&full["coverage"]),
        names(&properties["coverage"]["properties"])
    );
    let performer = full["actions"]
        .as_array()
        .expect("actions")
        .iter()
        .find(|action| action.get("performable_by").is_some())
        .expect("an action with every member");
    assert_eq!(
        keys(performer),
        names(&properties["actions"]["items"]["properties"])
    );
    let bare = golden("record-complete.json");
    assert_eq!(keys(&bare), names(&document["required"]));
    assert_eq!(
        keys(&bare["coverage"]),
        names(&properties["coverage"]["required"])
    );
    let available = golden("reported-partial.json")["actions"][0].clone();
    assert_eq!(
        keys(&available),
        names(&properties["actions"]["items"]["required"])
    );
}
