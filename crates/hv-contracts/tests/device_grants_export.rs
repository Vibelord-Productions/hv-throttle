//! Bless and compare the device grant export through a managed job.
//! `HV_SCHEMA_OUT` copies the generated file under `<out>/device-grants/`.

use std::fs;
use std::path::{Path, PathBuf};

use hv_contracts::identity::device_grant::{DeviceGrantId, schema};
use hv_contracts::model::WireEnum;
use hv_contracts::schema::{DIALECT, render};
use serde_json::json;

fn export_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("schema/device-grants")
}

fn write(dir: &Path, text: &str) {
    fs::create_dir_all(dir).expect("create the device grant export directory");
    fs::write(dir.join(schema::FILE_NAME), text).expect("write the device grant schema");
}

#[test]
fn checked_in_device_grants_export_matches_the_generated_schema() {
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
    eprintln!("device grant schema: mode={mode} differed={differed}");
    if std::env::var_os("HV_SCHEMA_BLESS").is_some() {
        write(&dir, &expected);
    }
    if let Some(out) = std::env::var_os("HV_SCHEMA_OUT") {
        write(&Path::new(&out).join("device-grants"), &expected);
    }
    let found = fs::read_to_string(path)
        .expect("device grant schema missing; bless with HV_SCHEMA_BLESS=1");
    assert_eq!(
        found, expected,
        "device grant schema drift; bless with HV_SCHEMA_BLESS=1"
    );
    let mut names: Vec<_> = fs::read_dir(&dir)
        .expect("read the export directory")
        .map(|entry| entry.expect("schema entry").file_name())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [std::ffi::OsString::from(schema::FILE_NAME)],
        "stale device grant schema files"
    );
}

#[test]
fn device_grants_export_metadata_and_list_bounds_follow_the_contract() {
    let document = schema::document();
    assert_eq!(document["$schema"], DIALECT);
    assert_eq!(document["$id"], schema::FILE_NAME);
    assert_eq!(
        document["properties"]["schema"]["const"],
        "hypervibe.device-grants/1"
    );
    for member in ["grants", "withheld"] {
        assert_eq!(
            document["properties"][member]["maxItems"],
            json!(DeviceGrantId::ALL.len())
        );
    }
}

#[test]
fn every_device_grant_string_has_an_alphabet_and_byte_bound() {
    fn check(schema: &serde_json::Value) {
        if schema["type"] == "string" {
            assert_eq!(schema["x-lanes-alphabet"], "token", "{schema}");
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
